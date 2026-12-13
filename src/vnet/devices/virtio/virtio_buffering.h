/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020-2025 Cisco and/or its affiliates.
 */
#pragma once

#include <vnet/interface.h>

#define VIRTIO_BUFFERING_DEFAULT_SIZE 1024
#define VIRTIO_BUFFERING_TIMEOUT 1e-5

typedef struct
{
  f64 timeout_ts;
  u32 *buffers;
  u32 node_index;
  u16 size;
  u16 free_size;
  u16 front;
  u16 back;
  u8 is_enable;
} virtio_vring_buffering_t;

#define VRING_TX_SCHEDULED 2

static_always_inline u8
virtio_txq_flags_is_scheduled (u16 *flags)
{
  return (*flags & VRING_TX_SCHEDULED) != 0;
}

static_always_inline void
virtio_txq_flags_set_scheduled (u16 *flags)
{
  *flags |= VRING_TX_SCHEDULED;
}

/*
 * The parts of a virtio tx vring that one pre-input poll touches. The caller
 * fills it from vnet_virtio_vring_t, so the poll can live here and be driven
 * without a virtio device.
 */
typedef struct
{
  clib_spinlock_t *lockp;
  u16 *flags;
  virtio_vring_buffering_t *buffering;
} virtio_txq_poll_t;

static_always_inline clib_error_t *
virtio_vring_buffering_init (virtio_vring_buffering_t ** buffering,
			     u32 node_index, u16 size)
{
  if (*buffering)
    return clib_error_return (0, "buffering: already initialized");

  if (!is_pow2 (size))
    return clib_error_return (0, "buffering: size must be power of 2");

  if (size > 32768)
    return clib_error_return (0, "buffering: size must be 32768 or lower");

  if (size == 0)
    size = VIRTIO_BUFFERING_DEFAULT_SIZE;

  virtio_vring_buffering_t *b_temp = 0;
  b_temp =
    (virtio_vring_buffering_t *)
    clib_mem_alloc (sizeof (virtio_vring_buffering_t));
  if (!b_temp)
    return clib_error_return (0, "buffering: memory allocation failed");

  clib_memset (b_temp, 0, sizeof (virtio_vring_buffering_t));

  b_temp->node_index = node_index;
  b_temp->free_size = size;
  b_temp->size = size;

  vec_validate_aligned (b_temp->buffers, size, CLIB_CACHE_LINE_BYTES);
  b_temp->is_enable = 1;

  *buffering = b_temp;
  return 0;
}

static_always_inline void
virtio_vring_buffering_buffers_free (vlib_main_t * vm,
				     virtio_vring_buffering_t * buffering)
{
  u16 n_buffers = buffering->size - buffering->free_size;
  if (n_buffers)
    {
      vlib_buffer_free_from_ring (vm, buffering->buffers, buffering->front,
				  buffering->size, n_buffers);
      buffering->free_size += n_buffers;
    }
}

static_always_inline void
virtio_vring_buffering_free (vlib_main_t * vm,
			     virtio_vring_buffering_t * buffering)
{
  if (buffering)
    {
      virtio_vring_buffering_buffers_free (vm, buffering);
      vec_free (buffering->buffers);
      clib_mem_free (buffering);
    }
}

static_always_inline u8
virtio_vring_buffering_is_enable (virtio_vring_buffering_t * buffering)
{
  if (buffering)
    return buffering->is_enable;

  return 0;
}

static_always_inline void
virtio_vring_buffering_set_is_enable (virtio_vring_buffering_t * buffering,
				      u8 is_enable)
{
  if (buffering)
    buffering->is_enable = is_enable;
}

static_always_inline void
virtio_vring_buffering_set_timeout (vlib_main_t * vm,
				    virtio_vring_buffering_t * buffering,
				    f64 timeout_expire)
{
  if (buffering)
    buffering->timeout_ts = vlib_time_now (vm) + timeout_expire;
}

static_always_inline u8
virtio_vring_buffering_is_timeout (vlib_main_t * vm,
				   virtio_vring_buffering_t * buffering)
{
  if (buffering && (buffering->timeout_ts < vlib_time_now (vm)))
    return 1;
  return 0;
}

static_always_inline u8
virtio_vring_buffering_is_empty (virtio_vring_buffering_t * buffering)
{
  if (buffering->size == buffering->free_size)
    return 1;
  return 0;
}

static_always_inline u8
virtio_vring_buffering_is_full (virtio_vring_buffering_t * buffering)
{
  if (buffering->free_size == 0)
    return 1;
  return 0;
}

static_always_inline u16
virtio_vring_n_buffers (virtio_vring_buffering_t * buffering)
{
  return (buffering->size - buffering->free_size);
}

static_always_inline u16
virtio_vring_buffering_store_packets (virtio_vring_buffering_t * buffering,
				      u32 * bi, u16 n_store)
{
  u16 mask, n_s = 0, i = 0;

  if (!virtio_vring_buffering_is_enable (buffering)
      || virtio_vring_buffering_is_full (buffering))
    return 0;

  mask = buffering->size - 1;
  n_s = clib_min (n_store, buffering->free_size);

  while (i < n_s)
    {
      buffering->buffers[buffering->back] = bi[i];
      buffering->back = (buffering->back + 1) & mask;
      buffering->free_size--;
      i++;
    }
  return n_s;
}

static_always_inline u32
virtio_vring_buffering_read_from_front (virtio_vring_buffering_t * buffering)
{
  u32 bi = ~0;
  u16 mask = buffering->size - 1;
  if (virtio_vring_buffering_is_empty (buffering))
    return bi;

  bi = buffering->buffers[buffering->front];
  buffering->buffers[buffering->front] = ~0;
  buffering->front = (buffering->front + 1) & mask;
  buffering->free_size++;
  return bi;
}

static_always_inline u32
virtio_vring_buffering_read_from_back (virtio_vring_buffering_t * buffering)
{
  u32 bi = ~0;
  u16 mask = buffering->size - 1;
  if (virtio_vring_buffering_is_empty (buffering))
    return bi;

  buffering->back = (buffering->back - 1) & mask;
  bi = buffering->buffers[buffering->back];
  buffering->buffers[buffering->back] = ~0;
  buffering->free_size++;
  return bi;
}

static_always_inline u8
virtio_vring_buffering_schedule_node_on_dispatcher (vlib_main_t *vm, vnet_hw_if_tx_queue_t *txq,
						    virtio_vring_buffering_t *buffering)
{
  if (buffering && virtio_vring_buffering_is_timeout (vm, buffering)
      && virtio_vring_n_buffers (buffering))
    {
      vlib_frame_t *f = vlib_get_frame_to_node (vm, buffering->node_index);
      vnet_hw_if_tx_frame_t *ft = vlib_frame_scalar_args (f);
      u32 *f_to = vlib_frame_vector_args (f);
      ft->shared_queue = txq->shared_queue;
      ft->queue_id = txq->queue_id;
      f_to[f->n_vectors] = virtio_vring_buffering_read_from_back (buffering);
      f->n_vectors++;
      vlib_put_frame_to_node (vm, buffering->node_index, f);
      virtio_vring_buffering_set_timeout (vm, buffering,
					  VIRTIO_BUFFERING_TIMEOUT);
      return 1;
    }
  return 0;
}

/*
 * One pre-input poll of a virtio tx queue whose buffering ring is shared by
 * several VPP threads. Only the thread that takes the queue lock may hand the
 * stored packets to the dispatcher, and the queue stays marked scheduled until
 * its next TX clears VRING_TX_SCHEDULED, so a second poll does not queue a
 * frame for packets that are already in flight.
 *
 * The flag is set only when the dispatcher actually queued a frame, which
 * needs packet_buffering to be enabled as well. The return value repeats the
 * flag as read under the lock after the poll, so it reports the queue's
 * scheduled state rather than whether this poll dispatched: a queue that was
 * already scheduled is left alone and still returns 1, while a poll that did
 * not take the lock, had buffering disabled, or flushed nothing returns 0.
 */
static_always_inline u8
virtio_txq_poll_shared_queue (vlib_main_t *vm, virtio_txq_poll_t *txq_vring,
			      vnet_hw_if_tx_queue_t *txq, u8 packet_buffering)
{
  u8 scheduled;

  if (!clib_spinlock_trylock (txq_vring->lockp))
    return 0;

  if (packet_buffering && !virtio_txq_flags_is_scheduled (txq_vring->flags) &&
      virtio_vring_buffering_schedule_node_on_dispatcher (vm, txq, txq_vring->buffering))
    virtio_txq_flags_set_scheduled (txq_vring->flags);
  scheduled = virtio_txq_flags_is_scheduled (txq_vring->flags);

  clib_spinlock_unlock (txq_vring->lockp);
  return scheduled;
}

static_always_inline u8 *
virtio_vring_buffering_format (u8 * s, va_list * args)
{
  virtio_vring_buffering_t *buffering =
    va_arg (*args, virtio_vring_buffering_t *);
  u32 indent = format_get_indent (s);

  if (!buffering)
    return s;

  indent += 2;

  if (buffering->is_enable)
    s = format (s, "packet-buffering: enable\n");
  else
    s = format (s, "packet-buffering: disable\n");
  s =
    format (s,
	    "%Usize %u n_buffers %u front %u back %u",
	    format_white_space, indent, buffering->size,
	    virtio_vring_n_buffers (buffering), buffering->front,
	    buffering->back);

  return s;
}
