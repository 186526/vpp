/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

/* flowprobe.h - ipfix probe plug-in header file */

#ifndef __included_flowprobe_h__
#define __included_flowprobe_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>

#include <vppinfra/hash.h>
#include <vppinfra/error.h>
#include <vnet/ipfix-export/flow_report.h>
#include <vnet/ipfix-export/flow_report_classify.h>
#include <vppinfra/tw_timer_2t_1w_2048sl.h>

/* Default timers in seconds */
#define FLOWPROBE_TIMER_ACTIVE   (15)
#define FLOWPROBE_TIMER_PASSIVE  120	// XXXX: FOR TESTING (30*60)
#define FLOWPROBE_LOG2_HASHSIZE  (18)

typedef enum
{
  FLOW_RECORD_L2 = 1 << 0,
  FLOW_RECORD_L3 = 1 << 1,
  FLOW_RECORD_L4 = 1 << 2,
  FLOW_RECORD_L2_IP4 = 1 << 3,
  FLOW_RECORD_L2_IP6 = 1 << 4,
} flowprobe_record_t;

typedef enum __attribute__ ((__packed__))
{
  FLOW_VARIANT_IP4 = 0,
  FLOW_VARIANT_IP6,
  FLOW_VARIANT_L2,
  FLOW_VARIANT_L2_IP4,
  FLOW_VARIANT_L2_IP6,
  FLOW_N_VARIANTS,
} flowprobe_variant_t;

typedef enum __attribute__ ((__packed__))
{
  FLOW_DIRECTION_RX = 0,
  FLOW_DIRECTION_TX,
  FLOW_DIRECTION_BOTH,
} flowprobe_direction_t;

STATIC_ASSERT (sizeof (flowprobe_variant_t) == 1,
	       "flowprobe_variant_t is expected to be 1 byte, "
	       "revisit padding in flowprobe_key_t");

#define FLOW_MAXIMUM_EXPORT_ENTRIES	(1024)

typedef struct
{
  /* what to collect per variant */
  flowprobe_record_t flags;
  /** ipfix buffers under construction, per-worker thread */
  vlib_buffer_t **buffers_per_worker;
  /** frames containing ipfix buffers, per-worker thread */
  vlib_frame_t **frames_per_worker;
  /** next record offset, per worker thread */
  u16 *next_record_offset_per_worker;
} flowprobe_protocol_context_t;

typedef struct __attribute__ ((aligned (8))) {
  u32 rx_sw_if_index;
  u32 tx_sw_if_index;
  u8 src_mac[6];
  u8 dst_mac[6];
  u16 ethertype;
  ip46_address_t src_address;
  ip46_address_t dst_address;
  u8 protocol;
  u16 src_port;
  u16 dst_port;
  flowprobe_variant_t which;
  flowprobe_direction_t direction;
} flowprobe_key_t;

typedef struct
{
  u32 sec;
  u32 nsec;
} timestamp_nsec_t;

typedef struct
{
  flowprobe_key_t key;
  u64 packetcount;
  u64 octetcount;
  timestamp_nsec_t flow_start;
  timestamp_nsec_t flow_end;
  f64 last_updated;
  f64 last_exported;
  /** Handle of the passive timer armed for this entry, or ~0 when none is
   * armed.  Only the worker that owns this pool element arms, stops or
   * clears it.  The wheel frees an expired slot before delivering the
   * expiry, so a handle whose timer already fired names a free slot;
   * flowprobe_expired_timer_callback clears the handle of every live entry
   * it reports, before that entry is looked at again, which is what keeps a
   * stop from reaching such a slot. */
  u32 passive_timer_handle;
  union
  {
    struct
    {
      u16 flags;
    } tcp;
  } prot;
} flowprobe_entry_t;

/**
 * @file
 * @brief flow-per-packet plugin header file
 */
typedef struct
{
  /** API message ID base */
  u16 msg_id_base;

  flowprobe_protocol_context_t context[FLOW_N_VARIANTS];
  /* Indexed by flowprobe_variant_t.  Each variant owns an independent
   * template slot so that IP4, IP6, L2, L2_IP4 and L2_IP6 cannot overwrite
   * one another when they share the same record flags. */
  u16 template_reports[FLOW_N_VARIANTS];
  u16 template_size[FLOW_N_VARIANTS];

  /** Time reference pair */
  u64 nanosecond_time_0;
  f64 vlib_time_0;

  /** Per CPU flow-state */
  u8 ht_log2len;		/* Hash table size is 2^log2len */
  u32 **hash_per_worker;
  flowprobe_entry_t **pool_per_worker;
  TWT (tw_timer_wheel) ** timers_per_worker;
  /** Expired passive timer indices, owned by the worker that drains them. */
  u32 **expired_passive_per_worker;
  /**
   * Published view of whether the owning worker still has work for the
   * timer process: expired indices to drain, or a wheel that is due for a
   * tick.  The vector header above is private to its worker and must never
   * be read from the main thread, so the worker publishes this hint
   * atomically and the timer process polls only this array.
   */
  u8 *expired_passive_backlog_per_worker;
  u64 *flush_completed_generation_per_worker[FLOW_N_VARIANTS];
  u64 flush_generation[FLOW_N_VARIANTS];

  flowprobe_record_t record;
  u32 active_timer;
  u32 passive_timer;
  flowprobe_entry_t *stateless_entry;

  bool initialized;
  bool disabled;
  u32 flush_in_progress;

  u16 template_per_flow[FLOW_N_VARIANTS];
  u8 *flow_per_interface;
  u8 *direction_per_interface;

  /** convenience vlib_main_t pointer */
  vlib_main_t *vlib_main;
  /** convenience vnet_main_t pointer */
  vnet_main_t *vnet_main;
} flowprobe_main_t;

extern flowprobe_main_t flowprobe_main;
extern vlib_node_registration_t flowprobe_walker_node;

/**
 * Whether the exporter has nowhere to send.
 *
 * The walk latches the answer into fm->disabled so that the packet path only
 * loads a bool.  Write the latch only where a refresher can exist: the walk
 * refreshes it once per tick, and the timer process that pokes the walk is
 * started when the stateful mode creates its state tables and then loops for
 * the life of the process, so a process that was stateful keeps its walk
 * running even after a switch to the stateless mode.  A process that never
 * was stateful has no refresher, and the stateless half must not depend on
 * one.
 */
static inline bool
flowprobe_exporter_disabled (void)
{
  ipfix_exporter_t *exp = pool_elt_at_index (flow_report_main.exporters, 0);

  return (ip_address_is_zero (&exp->ipfix_collector) || ip_address_is_zero (&exp->src_address));
}

void flowprobe_delete_by_index (u32 my_cpu_number, u32 poolindex);

u64 flowprobe_flush_callback_ip4 (void);
u64 flowprobe_flush_callback_ip6 (void);
u64 flowprobe_flush_callback_l2 (void);
u8 *format_flowprobe_entry (u8 * s, va_list * args);

#endif
