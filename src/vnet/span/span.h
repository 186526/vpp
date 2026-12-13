/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

#ifndef __span_h__
#define __span_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/l2/l2_output.h>

typedef enum
{
  SPAN_FEAT_DEVICE,
  SPAN_FEAT_L2,
  SPAN_FEAT_N
} span_feat_t;

typedef struct
{
  clib_bitmap_t *mirror_ports;
  u32 num_mirror_ports;
} span_mirror_t;

typedef struct
{
  span_mirror_t mirror_rxtx[SPAN_FEAT_N][VLIB_N_RX_TX];
} span_interface_t;

typedef struct
{
  /* l2 feature Next nodes */
  u32 l2_input_next[32];
  u32 l2_output_next[32];

  /* per-interface vector of span instances */
  span_interface_t *interfaces;

  /* number of interfaces with a device rx span, zero unless one is set */
  u32 n_device_rx_spans;

  /* biggest sw_if_index used so far */
  u32 max_sw_if_index;

  /* convenience */
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

  u16 msg_id_base;
} span_main_t;

extern span_main_t span_main;

/*
 * Whether sw_if_index mirrors its received frames with a device span.
 *
 * span-input runs on the interface the frame arrives on, before ethernet-input
 * matches a vlan tag against the subinterfaces of that interface, so a span
 * configured on a vlan subinterface is never reached there. ethernet-input
 * mirrors their traffic itself once the subinterface is known; this test is
 * what keeps that second path out of the way unless such a span exists.
 */
static_always_inline int
span_device_rx_span (u32 sw_if_index)
{
  span_main_t *sm = &span_main;

  if (sm->n_device_rx_spans == 0 || sw_if_index >= vec_len (sm->interfaces))
    return 0;

  return vec_elt_at_index (sm->interfaces, sw_if_index)
	   ->mirror_rxtx[SPAN_FEAT_DEVICE][VLIB_RX]
	   .num_mirror_ports != 0;
}

typedef struct
{
  u32 src_sw_if_index;		/* mirrored interface index */
  u32 mirror_sw_if_index;	/* output interface index */
} span_trace_t;

/*
 * Copy b0 into the mirror frame for dst_sw_if_index, giving the copy the vlan
 * tag rewrite and the header the destination expects. l2_hdr_offset is the
 * offset of the ethernet header in b0, or -1 to copy b0 as it is. Returns the
 * frame, allocated when mirror_frame is 0.
 */
vlib_frame_t *span_mirror_port (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b0,
				u32 sw_if_index0, u32 dst_sw_if_index, vlib_frame_t *mirror_frame,
				span_feat_t sf, word l2_hdr_offset);

/*
 * Mirror b0, whose received interface ethernet classification has just
 * changed to vnet_buffer (b0)->sw_if_index[VLIB_RX], when that interface has
 * a device rx span. The frames go out at the end of the node pass, with
 * span_mirror_rx_flush ().
 */
void span_mirror_rx_subif (vlib_main_t *vm, vlib_buffer_t *b0);

/* Send the frames span_mirror_rx_subif () filled */
void span_mirror_rx_flush (void);

#endif /* __span_h__ */

int span_add_delete_entry (vlib_main_t *vm, u32 src_sw_if_index,
			   u32 dst_sw_if_index, u8 state, span_feat_t sf);
