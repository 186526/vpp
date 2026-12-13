/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2021 Cisco Systems, Inc.
 */

#include <vlib/vlib.h>
#include <vppinfra/time.h>
#include <vppinfra/cache.h>
#include <vppinfra/error.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip.h>
#include <vnet/gso/gso.h>
#include <vnet/gso/gro_func.h>
#include <vnet/gso/hdr_offset_parser.h>
#include <vnet/interface.h>
#include <vnet/devices/virtio/virtio_buffering.h>
#include <vnet/tcp/tcp_packet.h>
#include <tap/internal.h>

#define MAX_GSO_PACKET_SIZE	 (TCP_MAX_GSO_SZ - 1)
#define MIN_GSO_SEGMENT_SIZE	 128
#define MAX_GSO_SEGMENT_SIZE	 2048
#define DEFAULT_GSO_SEGMENT_SIZE 1448

typedef struct _gso_test_data
{
  const char *name;
  const char *description;
  u8 *data;
  u32 data_size;
  u32 l4_hdr_len;
  u8 is_l2;
  u8 is_ip6;
  struct _gso_test_data *next;
} gso_test_data_t;

typedef struct
{
  int verbose;

  char *gso_name;
  u32 warmup_rounds;
  u32 rounds;
  u32 n_buffers;
  u32 buffer_size;
  u32 packet_size;
  u32 gso_size;
  gso_test_data_t *gso_test_data;
} gso_test_main_t;

gso_test_main_t gso_test_main;

#define GSO_TEST_REGISTER_DATA(x, ...)                                        \
  __VA_ARGS__ gso_test_data_t __gso_test_data_##x;                            \
  static void __clib_constructor __gso_test_data_fn_##x (void)                \
  {                                                                           \
    gso_test_main_t *gtm = &gso_test_main;                                    \
    __gso_test_data_##x.next = gtm->gso_test_data;                            \
    gtm->gso_test_data = &__gso_test_data_##x;                                \
  }                                                                           \
  __VA_ARGS__ gso_test_data_t __gso_test_data_##x

// ipv4
u8 gso_ipv4_tcp_data[64] = {
  0x02, 0xfe, 0x39, 0xe5, 0x09, 0x8f, 0x02, 0xfe, 0x2d, 0x18, 0x63, 0x18, 0x08,
  0x00, 0x45, 0x00, 0x05, 0xdc, 0xdb, 0x42, 0x40, 0x00, 0x40, 0x06, 0xc4, 0x85,
  0xc0, 0xa8, 0x0a, 0x02, 0xc0, 0xa8, 0x0a, 0x01, 0xd8, 0xde, 0x14, 0x51, 0x34,
  0x93, 0xa8, 0x1b, 0x7b, 0xef, 0x2e, 0x7e, 0x80, 0x10, 0x00, 0xe5, 0xc7, 0x03,
  0x00, 0x00, 0x01, 0x01, 0x08, 0x0a, 0xce, 0xaa, 0x00, 0x2f, 0xf2, 0xc3
};

GSO_TEST_REGISTER_DATA (gso_ipv4_tcp, static) = {
  .name = "ipv4-tcp",
  .description = "IPv4 TCP",
  .data = gso_ipv4_tcp_data,
  .data_size = sizeof (gso_ipv4_tcp_data),
  .l4_hdr_len = sizeof (tcp_header_t),
  .is_l2 = 1,
  .is_ip6 = 0,
};

// ipv6
u8 gso_ipv6_tcp_data[] = {
  0x02, 0xfe, 0x39, 0xe5, 0x09, 0x8f, 0x02, 0xfe, 0x2d, 0x18, 0x63, 0x18,
  0x08, 0x00, 0x60, 0x0d, 0xf4, 0x97, 0x00, 0x40, 0x06, 0x40, 0xfd, 0x01,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x10, 0x00, 0xfd, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x10, 0x01, 0xd8, 0xde, 0x14, 0x51, 0x34, 0x93,
  0xa8, 0x1b, 0x7b, 0xef, 0x2e, 0x7e, 0x80, 0x10, 0x00, 0xe5, 0xc7, 0x03,
  0x00, 0x00, 0x01, 0x01, 0x08, 0x0a, 0xce, 0xaa, 0x00, 0x2f, 0xf2, 0xc3
};

GSO_TEST_REGISTER_DATA (gso_ipv6_tcp, static) = {
  .name = "ipv6-tcp",
  .description = "IPv6 TCP",
  .data = gso_ipv6_tcp_data,
  .data_size = sizeof (gso_ipv6_tcp_data),
  .l4_hdr_len = sizeof (tcp_header_t),
  .is_l2 = 1,
  .is_ip6 = 1,
};

/*
 * this does not support tunnel packets
 */
static void
set_hdr_offsets (vlib_buffer_t *b0, u8 is_l2)
{
  u16 ethertype = 0, l2hdr_sz = 0;
  vnet_buffer_oflags_t oflags = 0;
  u8 l4_proto = 0;

  if (!is_l2)
    {
      switch (b0->data[0] & 0xf0)
	{
	case 0x40:
	  ethertype = ETHERNET_TYPE_IP4;
	  break;
	case 0x60:
	  ethertype = ETHERNET_TYPE_IP6;
	  break;
	}
    }
  else
    {
      ethernet_header_t *eh = (ethernet_header_t *) b0->data;
      ethertype = clib_net_to_host_u16 (eh->type);
      l2hdr_sz = sizeof (ethernet_header_t);

      if (ethernet_frame_is_tagged (ethertype))
	{
	  ethernet_vlan_header_t *vlan = (ethernet_vlan_header_t *) (eh + 1);

	  ethertype = clib_net_to_host_u16 (vlan->type);
	  l2hdr_sz += sizeof (*vlan);
	  if (ethertype == ETHERNET_TYPE_VLAN)
	    {
	      vlan++;
	      ethertype = clib_net_to_host_u16 (vlan->type);
	      l2hdr_sz += sizeof (*vlan);
	    }
	}
    }

  vnet_buffer (b0)->l2_hdr_offset = 0;
  vnet_buffer (b0)->l3_hdr_offset = l2hdr_sz;

  if (PREDICT_TRUE (ethertype == ETHERNET_TYPE_IP4))
    {
      ip4_header_t *ip4 = (ip4_header_t *) (b0->data + l2hdr_sz);
      vnet_buffer (b0)->l4_hdr_offset = l2hdr_sz + ip4_header_bytes (ip4);
      l4_proto = ip4->protocol;
      oflags |= VNET_BUFFER_OFFLOAD_F_IP_CKSUM;
      b0->flags |= (VNET_BUFFER_F_IS_IP4 | VNET_BUFFER_F_L2_HDR_OFFSET_VALID |
		    VNET_BUFFER_F_L3_HDR_OFFSET_VALID |
		    VNET_BUFFER_F_L4_HDR_OFFSET_VALID);
    }
  else if (PREDICT_TRUE (ethertype == ETHERNET_TYPE_IP6))
    {
      ip6_header_t *ip6 = (ip6_header_t *) (b0->data + l2hdr_sz);
      vnet_buffer (b0)->l4_hdr_offset = l2hdr_sz + sizeof (ip6_header_t);
      /* FIXME IPv6 EH traversal */
      l4_proto = ip6->protocol;
      b0->flags |= (VNET_BUFFER_F_IS_IP6 | VNET_BUFFER_F_L2_HDR_OFFSET_VALID |
		    VNET_BUFFER_F_L3_HDR_OFFSET_VALID |
		    VNET_BUFFER_F_L4_HDR_OFFSET_VALID);
    }
  if (l4_proto == IP_PROTOCOL_TCP)
    {
      oflags |= VNET_BUFFER_OFFLOAD_F_TCP_CKSUM;
    }
  else if (l4_proto == IP_PROTOCOL_UDP)
    {
      oflags |= VNET_BUFFER_OFFLOAD_F_UDP_CKSUM;
    }
  if (oflags)
    vnet_buffer_offload_flags_set (b0, oflags);
}

static u32
fill_buffers (vlib_main_t *vm, u32 *buffer_indices,
	      gso_test_data_t *gso_test_data, u32 n_buffers, u32 buffer_size,
	      u32 packet_size, u32 gso_size)
{
  u32 i;
  u8 *data = gso_test_data->data;
  u32 data_size = gso_test_data->data_size;
  u32 l4_hdr_len = gso_test_data->l4_hdr_len;
  u8 is_l2 = gso_test_data->is_l2;

  for (i = 0; i < n_buffers; i++)
    {
      u64 seed = clib_cpu_time_now ();
      vlib_buffer_t *b = vlib_get_buffer (vm, buffer_indices[i]);
      u32 len = 0;
      u32 remaining_data =
	(packet_size > buffer_size) ? (packet_size - buffer_size) : 0;

      clib_memcpy_fast (b->data, data, data_size);
      b->current_data = 0;

      for (u32 j = data_size; j < buffer_size; j += 8)
	*(u64 *) (b->data + j) = 1 + random_u64 (&seed);
      b->current_length = buffer_size;

      if (remaining_data)
	{
	  vlib_buffer_t *pb = b;
	  u32 n_alloc,
	    n_bufs = ((remaining_data + buffer_size - 1) / buffer_size);
	  u32 *buffers = 0;
	  u32 fill_data_size;
	  u32 k = 0;

	  vec_validate (buffers, n_bufs - 1);
	  n_alloc = vlib_buffer_alloc (vm, buffers, n_bufs);
	  if (n_alloc < n_bufs)
	    {
	      vlib_buffer_free (vm, buffers, n_alloc);
	      vlib_cli_output (
		vm, "vlib buffer alloc failed at %u requested %u actual %u", i,
		n_bufs, n_alloc);
	      return i;
	    }

	  do
	    {
	      pb->next_buffer = buffers[k];
	      pb->flags |= VLIB_BUFFER_NEXT_PRESENT;
	      pb = vlib_get_buffer (vm, buffers[k]);
	      pb->current_data = 0;
	      fill_data_size = clib_min (buffer_size, remaining_data);
	      remaining_data -= fill_data_size;
	      for (u32 l = 0; l < fill_data_size; l += 8)
		*(u64 *) (pb->data + l) = 1 + random_u64 (&seed);
	      pb->current_length = fill_data_size;
	      k++;
	      len += fill_data_size;
	    }
	  while (k < n_bufs);

	  set_hdr_offsets (b, is_l2);
	  b->flags |= VNET_BUFFER_F_GSO;
	  vnet_buffer2 (b)->gso_size = gso_size;
	  vnet_buffer2 (b)->gso_l4_hdr_sz = l4_hdr_len;
	}
      b->total_length_not_including_first_buffer = len;
      b->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
    }
  return i;
}

static_always_inline u32
gso_segment_buffer_test (vlib_main_t *vm, u32 bi,
			 vnet_interface_per_thread_data_t *ptd, u8 is_l2)
{
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  u32 n_tx_bytes = 0;

  if (PREDICT_TRUE (b->flags & VNET_BUFFER_F_GSO))
    {
      n_tx_bytes = gso_segment_buffer_inline (vm, ptd, b, is_l2);
    }

  return n_tx_bytes;
}

static clib_error_t *
test_gso_perf (vlib_main_t *vm, gso_test_main_t *gtm)
{
  clib_error_t *err = 0;
  vnet_interface_per_thread_data_t *ptd = 0;
  u32 packet_size = MAX_GSO_PACKET_SIZE;
  u32 buffer_size = vlib_buffer_get_default_data_size (vm);
  u32 gso_size;
  u32 n_buffers, warmup_rounds, rounds;
  u32 *buffer_indices = 0;
  u64 t0, t1, t2[10] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
  gso_test_data_t *gso_test_data = gtm->gso_test_data;
  int i, j, k;

  if (gtm->buffer_size > buffer_size)
    return clib_error_return (0, "buffer size must be <= %u", buffer_size);

  if (gtm->packet_size > packet_size)
    return clib_error_return (0, "gso packet size must be <= %u", packet_size);

  if ((gtm->gso_size > MAX_GSO_SEGMENT_SIZE) ||
      (gtm->gso_size < MIN_GSO_SEGMENT_SIZE))
    return clib_error_return (
      0, "gso segment size must be in between %u >= and <= %u",
      MIN_GSO_SEGMENT_SIZE, MAX_GSO_SEGMENT_SIZE);

  rounds = gtm->rounds ? gtm->rounds : 256;
  n_buffers = gtm->n_buffers ? gtm->n_buffers : 256;
  warmup_rounds = gtm->warmup_rounds ? gtm->warmup_rounds : 256;
  buffer_size = gtm->buffer_size ? gtm->buffer_size : buffer_size;
  gso_size = gtm->gso_size;
  packet_size = gtm->packet_size ? gtm->packet_size : packet_size;

  vec_validate_aligned (ptd, n_buffers - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (buffer_indices, n_buffers - 1, CLIB_CACHE_LINE_BYTES);

  vlib_cli_output (vm,
		   "GSO Segmentation: packet-size %u gso-size %u buffer-size "
		   "%u n_buffers %u rounds %u "
		   "warmup-rounds %u",
		   packet_size, gso_size, buffer_size, n_buffers, rounds,
		   warmup_rounds);
  vlib_cli_output (vm, "   cpu-freq %.2f GHz",
		   (f64) vm->clib_time.clocks_per_second * 1e-9);

  while (gso_test_data)
    {
      u32 n_filled = 0;
      u32 n_alloc = vlib_buffer_alloc (vm, buffer_indices, n_buffers);
      if (n_alloc != n_buffers)
	{
	  vlib_cli_output (vm, " Test: %s FAILED", gso_test_data->description);
	  err = clib_error_return (0, "buffer alloc failure");
	  vlib_buffer_free (vm, buffer_indices, n_alloc);
	  goto done;
	}
      n_filled = fill_buffers (vm, buffer_indices, gso_test_data, n_buffers,
			       buffer_size, packet_size, gso_size);

      u8 is_l2 = gso_test_data->is_l2;

      for (k = 0; k < warmup_rounds; k++)
	{
	  for (j = 0; j < n_filled; j++)
	    gso_segment_buffer_test (vm, buffer_indices[j], &ptd[j], is_l2);

	  for (j = 0; j < n_filled; j++)
	    {
	      vlib_buffer_free (vm, ptd[j].split_buffers,
				vec_len (ptd[j].split_buffers));
	      vec_free (ptd[j].split_buffers);
	    }
	}

      for (i = 0; i < 10; i++)
	{
	  for (k = 0; k < rounds; k++)
	    {
	      t0 = clib_cpu_time_now ();
	      for (j = 0; j < n_filled; j++)
		gso_segment_buffer_test (vm, buffer_indices[j], &ptd[j],
					 is_l2);

	      t1 = clib_cpu_time_now ();
	      t2[i] += (t1 - t0);
	      for (j = 0; j < n_filled; j++)
		{
		  vlib_buffer_free (vm, ptd[j].split_buffers,
				    vec_len (ptd[j].split_buffers));
		  vec_free (ptd[j].split_buffers);
		}
	    }
	}

      vlib_cli_output (
	vm, "===========================================================");
      vlib_cli_output (vm, " Test: %s", gso_test_data->description);
      vlib_cli_output (
	vm, "===========================================================");
      for (i = 0; i < 10; i++)
	{
	  // ticks per packet
	  f64 tpp1 = (f64) (t2[i]) / (n_filled * rounds);
	  // ticks per Byte
	  f64 tpB1 = (f64) (t2[i]) / (n_filled * rounds * packet_size);
	  // Packets per second
	  f64 Kpps1 = vm->clib_time.clocks_per_second * 1e-3 / tpp1;
	  // Throughput Giga-bits per second
	  f64 Gbps1 = vm->clib_time.clocks_per_second * 8 * 1e-9 / tpB1;

	  vlib_cli_output (
	    vm, "%-2u: %.03f ticks/packet, %.02f Kpps, %.02f Gbps\n", i + 1,
	    tpp1, Kpps1, Gbps1);
	}
      if (n_alloc)
	vlib_buffer_free (vm, buffer_indices, n_alloc);
      clib_memset (t2, 0, sizeof (t2));
      gso_test_data = gso_test_data->next;
    }

done:

  for (j = 0; j < vec_len (ptd); j++)
    {
      vec_free (ptd[j].split_buffers);
      vec_free (ptd[j].split_bufs);
    }
  vec_free (ptd);
  vec_free (buffer_indices);
  return err;
}

static clib_error_t *
test_gso_command_fn (vlib_main_t *vm, unformat_input_t *input,
		     vlib_cli_command_t *cmd)
{
  gso_test_main_t *gtm = &gso_test_main;
  clib_error_t *err = 0;
  f64 end, start, total_time;

  gtm->gso_size = DEFAULT_GSO_SEGMENT_SIZE;
  gtm->warmup_rounds = 0;
  gtm->rounds = 0;
  gtm->n_buffers = 0;
  gtm->buffer_size = 0;
  gtm->packet_size = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	gtm->verbose = 1;
      else if (unformat (input, "detail"))
	gtm->verbose = 2;
      else if (unformat (input, "buffers %u", &gtm->n_buffers))
	;
      else if (unformat (input, "buffer-size %u", &gtm->buffer_size))
	;
      else if (unformat (input, "packet-size %u", &gtm->packet_size))
	;
      else if (unformat (input, "gso-size %u", &gtm->gso_size))
	;
      else if (unformat (input, "rounds %u", &gtm->rounds))
	;
      else if (unformat (input, "warmup-rounds %u", &gtm->warmup_rounds))
	;
      else
	{
	  return clib_error_return (0, "unknown input '%U'",
				    format_unformat_error, input);
	}
    }

  start = clib_cpu_time_now ();
  err = test_gso_perf (vm, gtm);
  end = clib_cpu_time_now ();

  total_time = (f64) (end - start) / vm->clib_time.clocks_per_second;
  vlib_cli_output (vm, "Total Time Test Took %.02f seconds", total_time);

  return err;
}

VLIB_CLI_COMMAND (test_gso_command, static) = {
  .path = "test gso",
  .short_help = "test gso [buffers <n>] [buffer-size <size>] [packet-size "
		"<size>] [gso-size <size>] [rounds <n>] "
		"[warmup-rounds <n>]",
  .function = test_gso_command_fn,
};

static uword
gso_flow_table_test_sink_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  CLIB_UNUSED (vlib_node_runtime_t * n) = node;
  vlib_buffer_free (vm, vlib_frame_vector_args (frame), frame->n_vectors);
  return frame->n_vectors;
}

/*
 * Receives the frames that the GRO flow table dispatcher builds, so that a
 * test can inspect them before the packets are freed. The tx queue
 * descriptor travels in the frame scalar area.
 */
VLIB_REGISTER_NODE (gso_flow_table_test_sink_node) = {
  .function = gso_flow_table_test_sink_fn,
  .name = "gso-flow-table-test-sink",
  .vector_size = sizeof (u32),
  .scalar_size = sizeof (vnet_hw_if_tx_frame_t),
};

#define DISPATCH_TEST_CHECK(_cond, _comment)                                                       \
  do                                                                                               \
    {                                                                                              \
      if (!(_cond))                                                                                \
	{                                                                                          \
	  err = clib_error_return (0, "dispatch test: " _comment);                                 \
	  goto done;                                                                               \
	}                                                                                          \
    }                                                                                              \
  while (0)

static clib_error_t *
gso_flow_table_dispatch_test (vlib_main_t *vm)
{
  vlib_node_main_t *nm = &vm->node_main;
  gro_flow_table_t *flow_table = 0;
  vnet_hw_if_tx_frame_t *ft;
  vlib_pending_frame_t *pending;
  gro_flow_t *gro_flow;
  vlib_buffer_t *b;
  u32 bi = 0, n_alloc, pending_before, *vectors;
  vnet_hw_if_tx_queue_t txq = {
    .shared_queue = 1,
    .queue_id = 7,
  };
  clib_error_t *err = 0;
  f64 now;
  u8 is_dispatched, buffer_owned = 0;

  if (!gro_flow_table_init (&flow_table, 0 /* is_l2 */, gso_flow_table_test_sink_node.index))
    return clib_error_return (0, "flow table test: init failed");

  n_alloc = vlib_buffer_alloc (vm, &bi, 1);
  if (n_alloc != 1)
    {
      err = clib_error_return (0, "flow table test: buffer allocation failed");
      goto done;
    }
  buffer_owned = 1;

  b = vlib_get_buffer (vm, bi);
  clib_memset (b->data, 0, 64);
  b->flags = 0;
  b->current_data = 0;
  b->current_length = 64;

  gro_flow = &flow_table->gro_flow[0];
  gro_flow_store_packet (gro_flow, bi);
  gro_flow->last_ack_number = 0x11223344;
  flow_table->flow_table_size = 1;

  now = vlib_time_now (vm);

  /* Table timeout not yet due: nothing is dispatched, the flow is kept. */
  flow_table->timeout_ts = now + 1;
  gro_flow->next_timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  is_dispatched = vnet_gro_flow_table_schedule_node_on_dispatcher (vm, &txq, flow_table);
  DISPATCH_TEST_CHECK (is_dispatched == 0, "dispatched before the table timeout");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "frame queued before the table timeout");
  DISPATCH_TEST_CHECK (flow_table->timeout_ts == now + 1,
		       "table timeout changed before it was due");
  DISPATCH_TEST_CHECK (gro_flow->n_buffers == 1 && flow_table->flow_table_size == 1,
		       "flow dropped before the table timeout");

  /* Table timeout due, no flow expired: timeout reset, no frame queued. */
  flow_table->timeout_ts = now - 1;
  gro_flow->next_timeout_ts = now + 1;
  pending_before = vec_len (nm->pending_frames);
  is_dispatched = vnet_gro_flow_table_schedule_node_on_dispatcher (vm, &txq, flow_table);
  DISPATCH_TEST_CHECK (is_dispatched == 0, "dispatched an empty flush");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "frame queued by an empty flush");
  DISPATCH_TEST_CHECK (flow_table->timeout_ts > now, "table timeout not reset by an empty flush");
  DISPATCH_TEST_CHECK (flow_table->n_vectors == 0, "empty flush counted a vector");
  DISPATCH_TEST_CHECK (gro_flow->n_buffers == 1 && flow_table->flow_table_size == 1,
		       "flow dropped by an empty flush");

  /* Table timeout due and the flow expired: exactly one frame is queued. */
  flow_table->timeout_ts = now - 1;
  gro_flow->next_timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  is_dispatched = vnet_gro_flow_table_schedule_node_on_dispatcher (vm, &txq, flow_table);
  if (is_dispatched)
    buffer_owned = 0;
  DISPATCH_TEST_CHECK (is_dispatched == 1, "expired flow not dispatched");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before + 1,
		       "no frame queued for the expired flow");
  DISPATCH_TEST_CHECK (flow_table->flow_table_size == 0, "expired flow left in the table");
  DISPATCH_TEST_CHECK (flow_table->n_vectors == 1, "dispatched flow not counted");

  pending = vec_elt_at_index (nm->pending_frames, pending_before);
  ft = vlib_frame_scalar_args (pending->frame);
  vectors = vlib_frame_vector_args (pending->frame);
  DISPATCH_TEST_CHECK (pending->frame->n_vectors == 1 && vectors[0] == bi,
		       "frame does not carry the expired packet");
  DISPATCH_TEST_CHECK (ft->shared_queue == 1 && ft->queue_id == txq.queue_id,
		       "frame does not carry the tx queue descriptor");

done:
  /* A flushed packet belongs to the pending frame and is freed by the sink. */
  if (buffer_owned)
    vlib_buffer_free (vm, &bi, 1);
  gro_flow_table_free (flow_table);
  return err;
}

static clib_error_t *
virtio_buffering_dispatch_test (vlib_main_t *vm)
{
  vlib_node_main_t *nm = &vm->node_main;
  virtio_vring_buffering_t *buffering = 0;
  vnet_hw_if_tx_frame_t *ft;
  vlib_pending_frame_t *pending;
  u32 bi = 0, n_alloc, pending_before, *vectors;
  vnet_hw_if_tx_queue_t txq = {
    .shared_queue = 1,
    .queue_id = 9,
  };
  clib_error_t *err = 0;
  f64 now;
  u8 is_dispatched, buffer_allocated = 0;

  err = virtio_vring_buffering_init (&buffering, gso_flow_table_test_sink_node.index, 8);
  if (err)
    return err;

  n_alloc = vlib_buffer_alloc (vm, &bi, 1);
  if (n_alloc != 1)
    {
      err = clib_error_return (0, "buffering test: buffer allocation failed");
      goto done;
    }
  buffer_allocated = 1;

  if (virtio_vring_buffering_store_packets (buffering, &bi, 1) != 1)
    {
      err = clib_error_return (0, "buffering test: store failed");
      goto done;
    }
  buffer_allocated = 0;

  now = vlib_time_now (vm);

  /* Timeout not yet due: stored packet stays, nothing is dispatched. */
  buffering->timeout_ts = now + 1;
  pending_before = vec_len (nm->pending_frames);
  is_dispatched = virtio_vring_buffering_schedule_node_on_dispatcher (vm, &txq, buffering);
  DISPATCH_TEST_CHECK (is_dispatched == 0, "buffering dispatched before its timeout");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "buffering queued a frame before its timeout");
  DISPATCH_TEST_CHECK (virtio_vring_n_buffers (buffering) == 1,
		       "buffering dropped a packet before its timeout");

  /* Timeout due with a stored packet: one frame carrying the tx queue. */
  buffering->timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  is_dispatched = virtio_vring_buffering_schedule_node_on_dispatcher (vm, &txq, buffering);
  DISPATCH_TEST_CHECK (is_dispatched == 1, "buffering did not dispatch a stored packet");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before + 1,
		       "buffering queued no frame for a stored packet");
  DISPATCH_TEST_CHECK (buffering->timeout_ts > now, "buffering timeout not reset");
  DISPATCH_TEST_CHECK (virtio_vring_n_buffers (buffering) == 0, "dispatched packet kept");

  pending = vec_elt_at_index (nm->pending_frames, pending_before);
  ft = vlib_frame_scalar_args (pending->frame);
  vectors = vlib_frame_vector_args (pending->frame);
  DISPATCH_TEST_CHECK (pending->frame->n_vectors == 1 && vectors[0] == bi,
		       "buffering frame does not carry the stored packet");
  DISPATCH_TEST_CHECK (ft->shared_queue == 1 && ft->queue_id == txq.queue_id,
		       "buffering frame does not carry the tx queue descriptor");

  /* Timeout due with nothing stored: no frame is queued. */
  buffering->timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  is_dispatched = virtio_vring_buffering_schedule_node_on_dispatcher (vm, &txq, buffering);
  DISPATCH_TEST_CHECK (is_dispatched == 0, "buffering dispatched an empty ring");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "buffering queued a frame for an empty ring");

done:
  /* A stored packet is freed with the ring, a dispatched one by the sink. */
  if (buffer_allocated)
    vlib_buffer_free (vm, &bi, 1);
  virtio_vring_buffering_free (vm, buffering);
  return err;
}

static clib_error_t *
tap_pre_input_dispatch_test (vlib_main_t *vm)
{
  vlib_node_main_t *nm = &vm->node_main;
  gro_flow_table_t *flow_table = 0;
  vnet_hw_if_tx_frame_t *ft;
  vlib_pending_frame_t *pending;
  tap_txq_t txq_vring;
  gro_flow_t *gro_flow;
  vlib_buffer_t *b;
  u32 bi = 0, n_alloc, pending_before, *vectors;
  vnet_hw_if_tx_queue_t txq = {
    .shared_queue = 1,
    .queue_id = 5,
  };
  clib_error_t *err = 0;
  f64 now;
  u8 is_scheduled, buffer_owned = 0;

  if (!gro_flow_table_init (&flow_table, 0 /* is_l2 */, gso_flow_table_test_sink_node.index))
    return clib_error_return (0, "tap poll test: init failed");
  clib_memset (&txq_vring, 0, sizeof (txq_vring));
  txq_vring.flow_table = flow_table;

  now = vlib_time_now (vm);

  /* Non-shared queue: the dispatcher is still called, but the per-queue flag
   * belongs to shared queues only, so the poll never reports scheduled. */
  flow_table->timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  txq.shared_queue = 0;
  is_scheduled = tap_txq_dispatch_inline (vm, &txq_vring, &txq);
  txq.shared_queue = 1;
  DISPATCH_TEST_CHECK (is_scheduled == 0, "tap poll reported a non-shared queue as scheduled");
  DISPATCH_TEST_CHECK (txq_vring.tx_is_scheduled == 0,
		       "tap poll marked a non-shared queue scheduled");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "tap poll queued a frame for an empty non-shared queue");
  DISPATCH_TEST_CHECK (flow_table->timeout_ts > now,
		       "tap poll skipped the dispatcher for a non-shared queue");

  n_alloc = vlib_buffer_alloc (vm, &bi, 1);
  if (n_alloc != 1)
    {
      err = clib_error_return (0, "tap poll test: buffer allocation failed");
      goto done;
    }
  buffer_owned = 1;

  b = vlib_get_buffer (vm, bi);
  clib_memset (b->data, 0, 64);
  b->flags = 0;
  b->current_data = 0;
  b->current_length = 64;

  gro_flow = &flow_table->gro_flow[0];
  gro_flow_store_packet (gro_flow, bi);
  gro_flow->last_ack_number = 0x11223344;
  flow_table->flow_table_size = 1;

  now = vlib_time_now (vm);

  /* Timeout not due: nothing is flushed, the shared queue stays unscheduled. */
  flow_table->timeout_ts = now + 1;
  gro_flow->next_timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = tap_txq_dispatch_inline (vm, &txq_vring, &txq);
  DISPATCH_TEST_CHECK (is_scheduled == 0,
		       "tap poll reported a scheduled queue before the table timeout");
  DISPATCH_TEST_CHECK (txq_vring.tx_is_scheduled == 0,
		       "tap poll marked the shared queue scheduled with nothing to flush");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "tap poll queued a frame before the table timeout");
  DISPATCH_TEST_CHECK (gro_flow->n_buffers == 1, "tap poll dropped a stored packet");

  /* Table timeout due, no flow expired: empty flush, queue still unscheduled. */
  flow_table->timeout_ts = now - 1;
  gro_flow->next_timeout_ts = now + 1;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = tap_txq_dispatch_inline (vm, &txq_vring, &txq);
  DISPATCH_TEST_CHECK (is_scheduled == 0, "tap poll reported a scheduled queue for an empty flush");
  DISPATCH_TEST_CHECK (txq_vring.tx_is_scheduled == 0,
		       "tap poll marked the shared queue scheduled for an empty flush");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "tap poll queued a frame for an empty flush");
  DISPATCH_TEST_CHECK (flow_table->timeout_ts > now, "tap poll did not reset the table timeout");
  DISPATCH_TEST_CHECK (gro_flow->n_buffers == 1, "tap poll dropped a packet on an empty flush");

  /* Queue already scheduled from an earlier poll: the flush is skipped, so a
   * due timeout with a stored packet must not be dispatched twice. */
  flow_table->timeout_ts = now - 1;
  gro_flow->next_timeout_ts = now - 1;
  txq_vring.tx_is_scheduled = 1;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = tap_txq_dispatch_inline (vm, &txq_vring, &txq);
  DISPATCH_TEST_CHECK (is_scheduled == 1, "tap poll cleared an already scheduled queue");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "tap poll dispatched a queue that was already scheduled");
  DISPATCH_TEST_CHECK (gro_flow->n_buffers == 1, "tap poll flushed an already scheduled queue");

  /* Table timeout due and the flow expired: a frame is queued, the queue is
   * marked scheduled, and the flushed packet moves to the pending frame. */
  flow_table->timeout_ts = now - 1;
  gro_flow->next_timeout_ts = now - 1;
  txq_vring.tx_is_scheduled = 0;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = tap_txq_dispatch_inline (vm, &txq_vring, &txq);
  if (gro_flow->n_buffers == 0)
    buffer_owned = 0;
  DISPATCH_TEST_CHECK (is_scheduled == 1, "tap poll did not report the queued frame");
  DISPATCH_TEST_CHECK (txq_vring.tx_is_scheduled == 1,
		       "tap poll did not mark the shared queue scheduled after a dispatch");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before + 1,
		       "tap poll queued no frame for the expired flow");
  DISPATCH_TEST_CHECK (flow_table->flow_table_size == 0,
		       "tap poll left the expired flow in the table");

  pending = vec_elt_at_index (nm->pending_frames, pending_before);
  ft = vlib_frame_scalar_args (pending->frame);
  vectors = vlib_frame_vector_args (pending->frame);
  DISPATCH_TEST_CHECK (pending->frame->n_vectors == 1 && vectors[0] == bi,
		       "tap poll frame does not carry the flushed packet");
  DISPATCH_TEST_CHECK (ft->shared_queue == 1 && ft->queue_id == txq.queue_id,
		       "tap poll frame does not carry the tx queue descriptor");

  /* The next TX clears the flag; the following poll has nothing to flush and
   * must leave the queue unscheduled. */
  txq_vring.tx_is_scheduled = 0;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = tap_txq_dispatch_inline (vm, &txq_vring, &txq);
  DISPATCH_TEST_CHECK (is_scheduled == 0,
		       "tap poll marked the queue scheduled after the next TX cleared it");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "tap poll queued a frame with an empty flow table");

done:
  if (buffer_owned)
    vlib_buffer_free (vm, &bi, 1);
  gro_flow_table_free (flow_table);
  return err;
}

static clib_error_t *
virtio_pre_input_dispatch_test (vlib_main_t *vm)
{
  vlib_node_main_t *nm = &vm->node_main;
  virtio_vring_buffering_t *buffering = 0;
  vnet_hw_if_tx_frame_t *ft;
  vlib_pending_frame_t *pending;
  virtio_txq_poll_t poll = { 0 };
  vnet_hw_if_tx_queue_t txq = {
    .shared_queue = 1,
    .queue_id = 9,
  };
  clib_spinlock_t lockp = 0;
  clib_error_t *err = 0;
  u32 bi = 0, n_alloc, pending_before, *vectors;
  u16 flags = 0;
  f64 now;
  u8 is_scheduled, buffer_allocated = 0;

  err = virtio_vring_buffering_init (&buffering, gso_flow_table_test_sink_node.index, 8);
  if (err)
    return err;

  clib_spinlock_init (&lockp);
  poll.lockp = &lockp;
  poll.flags = &flags;
  poll.buffering = buffering;

  now = vlib_time_now (vm);

  /* Non-shared queue: the dispatcher is called and the due ring is flushed,
   * but the per-queue flag belongs to shared queues only, so the poll neither
   * reports nor sets it. */
  n_alloc = vlib_buffer_alloc (vm, &bi, 1);
  if (n_alloc != 1)
    {
      err = clib_error_return (0, "virtio poll test: buffer allocation failed");
      goto done;
    }
  buffer_allocated = 1;
  if (virtio_vring_buffering_store_packets (buffering, &bi, 1) != 1)
    {
      err = clib_error_return (0, "virtio poll test: store failed");
      goto done;
    }
  buffer_allocated = 0;

  buffering->timeout_ts = now - 1;
  txq.shared_queue = 0;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = virtio_txq_dispatch_inline (vm, &poll, &txq, 1);
  txq.shared_queue = 1;
  DISPATCH_TEST_CHECK (is_scheduled == 0, "virtio poll reported a non-shared queue as scheduled");
  DISPATCH_TEST_CHECK (!virtio_txq_flags_is_scheduled (&flags),
		       "virtio poll marked a non-shared queue scheduled");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before + 1,
		       "virtio poll did not flush a due non-shared ring");
  DISPATCH_TEST_CHECK (virtio_vring_n_buffers (buffering) == 0,
		       "virtio poll kept a flushed non-shared packet in the ring");

  n_alloc = vlib_buffer_alloc (vm, &bi, 1);
  if (n_alloc != 1)
    {
      err = clib_error_return (0, "virtio poll test: buffer allocation failed");
      goto done;
    }
  buffer_allocated = 1;
  if (virtio_vring_buffering_store_packets (buffering, &bi, 1) != 1)
    {
      err = clib_error_return (0, "virtio poll test: store failed");
      goto done;
    }
  buffer_allocated = 0;

  now = vlib_time_now (vm);

  /* Timeout not due: nothing is flushed, the shared queue stays unscheduled. */
  buffering->timeout_ts = now + 1;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = virtio_txq_dispatch_inline (vm, &poll, &txq, 1 /* packet_buffering */);
  DISPATCH_TEST_CHECK (is_scheduled == 0,
		       "virtio poll reported a scheduled queue before the buffering timeout");
  DISPATCH_TEST_CHECK (!virtio_txq_flags_is_scheduled (&flags),
		       "virtio poll marked the shared queue scheduled with nothing to flush");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "virtio poll queued a frame before the buffering timeout");
  DISPATCH_TEST_CHECK (virtio_vring_n_buffers (buffering) == 1,
		       "virtio poll dropped a stored packet");

  /* Timeout due, stored packet, buffering disabled: the dispatcher is not
   * called at all, so the queue must stay unscheduled and the packet stored. */
  buffering->timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = virtio_txq_dispatch_inline (vm, &poll, &txq, 0 /* packet_buffering */);
  DISPATCH_TEST_CHECK (is_scheduled == 0,
		       "virtio poll scheduled a queue with packet buffering disabled");
  DISPATCH_TEST_CHECK (
    !virtio_txq_flags_is_scheduled (&flags),
    "virtio poll marked the shared queue scheduled with packet buffering disabled");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "virtio poll queued a frame with packet buffering disabled");
  DISPATCH_TEST_CHECK (virtio_vring_n_buffers (buffering) == 1,
		       "virtio poll dropped a packet with packet buffering disabled");

  /* Timeout due with a stored packet: a frame is queued and the queue is marked. */
  buffering->timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = virtio_txq_dispatch_inline (vm, &poll, &txq, 1);
  DISPATCH_TEST_CHECK (is_scheduled == 1, "virtio poll did not report the queued frame");
  DISPATCH_TEST_CHECK (virtio_txq_flags_is_scheduled (&flags),
		       "virtio poll did not mark the shared queue scheduled after a dispatch");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before + 1,
		       "virtio poll queued no frame for a stored packet");
  DISPATCH_TEST_CHECK (buffering->timeout_ts > now,
		       "virtio poll did not reset the buffering timeout");
  DISPATCH_TEST_CHECK (virtio_vring_n_buffers (buffering) == 0,
		       "virtio poll kept the dispatched packet in the ring");

  pending = vec_elt_at_index (nm->pending_frames, pending_before);
  ft = vlib_frame_scalar_args (pending->frame);
  vectors = vlib_frame_vector_args (pending->frame);
  DISPATCH_TEST_CHECK (pending->frame->n_vectors == 1 && vectors[0] == bi,
		       "virtio poll frame does not carry the stored packet");
  DISPATCH_TEST_CHECK (ft->shared_queue == 1 && ft->queue_id == txq.queue_id,
		       "virtio poll frame does not carry the tx queue descriptor");

  /* The next TX clears the flag; the following poll has nothing to flush. */
  flags = 0;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = virtio_txq_dispatch_inline (vm, &poll, &txq, 1);
  DISPATCH_TEST_CHECK (is_scheduled == 0,
		       "virtio poll marked the queue scheduled after the next TX cleared it");
  DISPATCH_TEST_CHECK (!virtio_txq_flags_is_scheduled (&flags),
		       "virtio poll left the shared queue marked after clearing");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "virtio poll queued a frame for an empty ring");

  /* Timeout due with an empty ring: no frame, queue stays unscheduled. */
  buffering->timeout_ts = now - 1;
  pending_before = vec_len (nm->pending_frames);
  is_scheduled = virtio_txq_dispatch_inline (vm, &poll, &txq, 1);
  DISPATCH_TEST_CHECK (is_scheduled == 0,
		       "virtio poll reported a scheduled queue for an empty ring");
  DISPATCH_TEST_CHECK (!virtio_txq_flags_is_scheduled (&flags),
		       "virtio poll marked the shared queue scheduled for an empty ring");
  DISPATCH_TEST_CHECK (vec_len (nm->pending_frames) == pending_before,
		       "virtio poll queued a frame for an empty ring");

done:
  if (buffer_allocated)
    vlib_buffer_free (vm, &bi, 1);
  virtio_vring_buffering_free (vm, buffering);
  clib_spinlock_free (&lockp);
  return err;
}

static clib_error_t *
test_gso_dispatch_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  clib_error_t *err;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);

  err = gso_flow_table_dispatch_test (vm);
  if (err)
    return err;

  err = virtio_buffering_dispatch_test (vm);
  if (err)
    return err;

  err = tap_pre_input_dispatch_test (vm);
  if (err)
    return err;

  return virtio_pre_input_dispatch_test (vm);
}

VLIB_CLI_COMMAND (test_gso_dispatch_command, static) = {
  .path = "test gso-dispatch",
  .short_help = "test gso-dispatch",
  .function = test_gso_dispatch_command_fn,
};

static clib_error_t *
gso_test_init (vlib_main_t *vm)
{
  return (0);
}

VLIB_INIT_FUNCTION (gso_test_init);
