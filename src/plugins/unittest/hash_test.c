/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2021 Cisco Systems, Inc.
 */

#include <vlib/vlib.h>
#include <vppinfra/time.h>
#include <vppinfra/cache.h>
#include <vppinfra/error.h>
#include <vnet/hash/hash.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/ip6_hop_by_hop_packet.h>
#include <vnet/udp/udp_packet.h>

#define HASH_TEST_DATA_SIZE 2048

/* The frames the deterministic checks build. The largest one is a QinQ frame
 * with two VLAN tags, an IPv6 header, a hop-by-hop header, a UDP header and
 * 132 payload bytes: 210 bytes. */
#define HASH_TEST_FRAME_SIZE 256

typedef struct _hash_test_data
{
  const char *name;
  const char *description;
  u8 *data;
  u32 data_size;
  vnet_hash_fn_type_t ftype;
  struct _hash_test_data *next;
} hash_test_data_t;

typedef struct
{
  int verbose;

  char *hash_name;
  u32 warmup_rounds;
  u32 rounds;
  u32 n_buffers;

  hash_test_data_t *hash_test_data;
} hash_test_main_t;

hash_test_main_t hash_test_main;

#define HASH_TEST_REGISTER_DATA(x, ...)                                       \
  __VA_ARGS__ hash_test_data_t __hash_test_data_##x;                          \
  static void __clib_constructor __hash_test_data_fn_##x (void)               \
  {                                                                           \
    hash_test_main_t *htm = &hash_test_main;                                  \
    __hash_test_data_##x.next = htm->hash_test_data;                          \
    htm->hash_test_data = &__hash_test_data_##x;                              \
  }                                                                           \
  __VA_ARGS__ hash_test_data_t __hash_test_data_##x

// qinq
u8 eth_qinq_ipv4_tcp_data[72] = {
  0x02, 0xfe, 0x39, 0xe5, 0x09, 0x8f, 0x02, 0xfe, 0x2d, 0x18, 0x63, 0x18,
  0x88, 0xa8, 0x03, 0xe8, 0x81, 0x00, 0x03, 0xe8, 0x08, 0x00, 0x45, 0x00,
  0x05, 0xdc, 0xdb, 0x42, 0x40, 0x00, 0x40, 0x06, 0xc4, 0x85, 0xc0, 0xa8,
  0x0a, 0x02, 0xc0, 0xa8, 0x0a, 0x01, 0xd8, 0xde, 0x14, 0x51, 0x34, 0x93,
  0xa8, 0x1b, 0x7b, 0xef, 0x2e, 0x7e, 0x80, 0x10, 0x00, 0xe5, 0xc7, 0x03,
  0x00, 0x00, 0x01, 0x01, 0x08, 0x0a, 0xce, 0xaa, 0x00, 0x2f, 0xf2, 0xc3
};

HASH_TEST_REGISTER_DATA (eth_qinq_ipv4_tcp, static) = {
  .name = "eth-qinq-ipv4-tcp",
  .description = "Ethernet QinQ IPv4 TCP",
  .data = eth_qinq_ipv4_tcp_data,
  .data_size = sizeof (eth_qinq_ipv4_tcp_data),
  .ftype = VNET_HASH_FN_TYPE_ETHERNET,
};

// vlan
u8 eth_vlan_ipv4_tcp_data[68] = {
  0x02, 0xfe, 0x39, 0xe5, 0x09, 0x8f, 0x02, 0xfe, 0x2d, 0x18, 0x63, 0x18,
  0x81, 0x00, 0x03, 0xe8, 0x08, 0x00, 0x45, 0x00, 0x05, 0xdc, 0xdb, 0x42,
  0x40, 0x00, 0x40, 0x06, 0xc4, 0x85, 0xc0, 0xa8, 0x0a, 0x02, 0xc0, 0xa8,
  0x0a, 0x01, 0xd8, 0xde, 0x14, 0x51, 0x34, 0x93, 0xa8, 0x1b, 0x7b, 0xef,
  0x2e, 0x7e, 0x80, 0x10, 0x00, 0xe5, 0xc7, 0x03, 0x00, 0x00, 0x01, 0x01,
  0x08, 0x0a, 0xce, 0xaa, 0x00, 0x2f, 0xf2, 0xc3
};

HASH_TEST_REGISTER_DATA (eth_vlan_ipv4_tcp, static) = {
  .name = "eth-vlan-ipv4-tcp",
  .description = "Ethernet Vlan IPv4 TCP",
  .data = eth_vlan_ipv4_tcp_data,
  .data_size = sizeof (eth_vlan_ipv4_tcp_data),
  .ftype = VNET_HASH_FN_TYPE_ETHERNET,
};

// ethernet
u8 eth_ipv4_tcp_data[64] = {
  0x02, 0xfe, 0x39, 0xe5, 0x09, 0x8f, 0x02, 0xfe, 0x2d, 0x18, 0x63, 0x18, 0x08,
  0x00, 0x45, 0x00, 0x05, 0xdc, 0xdb, 0x42, 0x40, 0x00, 0x40, 0x06, 0xc4, 0x85,
  0xc0, 0xa8, 0x0a, 0x02, 0xc0, 0xa8, 0x0a, 0x01, 0xd8, 0xde, 0x14, 0x51, 0x34,
  0x93, 0xa8, 0x1b, 0x7b, 0xef, 0x2e, 0x7e, 0x80, 0x10, 0x00, 0xe5, 0xc7, 0x03,
  0x00, 0x00, 0x01, 0x01, 0x08, 0x0a, 0xce, 0xaa, 0x00, 0x2f, 0xf2, 0xc3
};

HASH_TEST_REGISTER_DATA (eth_ipv4_tcp, static) = {
  .name = "eth-ipv4-tcp",
  .description = "Ethernet IPv4 TCP",
  .data = eth_ipv4_tcp_data,
  .data_size = sizeof (eth_ipv4_tcp_data),
  .ftype = VNET_HASH_FN_TYPE_ETHERNET,
};

// udp
u8 eth_ipv4_udp_data[42] = { 0x62, 0x36, 0xbe, 0xff, 0x91, 0x20, 0x5e,
			     0x2c, 0xaf, 0x2e, 0x1e, 0x51, 0x08, 0x00,
			     0x45, 0x00, 0x05, 0xc4, 0x9d, 0xc3, 0x40,
			     0x00, 0x33, 0x11, 0x49, 0x61, 0x3e, 0xd2,
			     0x12, 0x28, 0x0a, 0x09, 0x00, 0x02, 0x14,
			     0x58, 0xc0, 0xd8, 0x05, 0xb0, 0x75, 0xbd };

HASH_TEST_REGISTER_DATA (eth_ipv4_udp, static) = {
  .name = "eth-ipv4-udp",
  .description = "Ethernet IPv4 UDP",
  .data = eth_ipv4_udp_data,
  .data_size = sizeof (eth_ipv4_udp_data),
  .ftype = VNET_HASH_FN_TYPE_ETHERNET,
};

// ipv4
u8 ipv4_tcp_data[50] = { 0x45, 0x00, 0x05, 0xdc, 0xdb, 0x42, 0x40, 0x00, 0x40,
			 0x06, 0xc4, 0x85, 0xc0, 0xa8, 0x0a, 0x02, 0xc0, 0xa8,
			 0x0a, 0x01, 0xd8, 0xde, 0x14, 0x51, 0x34, 0x93, 0xa8,
			 0x1b, 0x7b, 0xef, 0x2e, 0x7e, 0x80, 0x10, 0x00, 0xe5,
			 0xc7, 0x03, 0x00, 0x00, 0x01, 0x01, 0x08, 0x0a, 0xce,
			 0xaa, 0x00, 0x2f, 0xf2, 0xc3 };

HASH_TEST_REGISTER_DATA (ipv4_tcp, static) = {
  .name = "ipv4-tcp",
  .description = "IPv4 TCP",
  .data = ipv4_tcp_data,
  .data_size = sizeof (ipv4_tcp_data),
  .ftype = VNET_HASH_FN_TYPE_IP,
};

u8 ipv4_icmp_data[84] = {
  0x45, 0x00, 0x00, 0x54, 0xb7, 0xe6, 0x40, 0x00, 0x40, 0x01, 0xed, 0x6e,
  0xc0, 0xa8, 0x0a, 0x01, 0xc0, 0xa8, 0x0a, 0x02, 0x08, 0x00, 0xc7, 0x84,
  0x00, 0x16, 0x00, 0x92, 0xfd, 0xdb, 0xd9, 0x60, 0x00, 0x00, 0x00, 0x00,
  0x91, 0xc3, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x11, 0x12, 0x13,
  0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
  0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
  0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37

};

HASH_TEST_REGISTER_DATA (ipv4_icmp, static) = {
  .name = "ipv4-icmp",
  .description = "IPv4 ICMP",
  .data = ipv4_icmp_data,
  .data_size = sizeof (ipv4_icmp_data),
  .ftype = VNET_HASH_FN_TYPE_IP,
};

// ip6
u8 ipv6_icmp6_data[104] = {
  0x60, 0x0d, 0xf4, 0x97, 0x00, 0x40, 0x3a, 0x40, 0xfd, 0x01, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0xfd, 0x01,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
  0x01, 0x80, 0x00, 0x10, 0x84, 0xb1, 0x25, 0x00, 0x01, 0x22, 0x57, 0xf0, 0x60,
  0x00, 0x00, 0x00, 0x00, 0xcb, 0x4a, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
  0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
  0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a,
  0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
};

HASH_TEST_REGISTER_DATA (ipv6_icmp6, static) = {
  .name = "ipv6-icmp6",
  .description = "IPv6 ICMP6",
  .data = ipv6_icmp6_data,
  .data_size = sizeof (ipv6_icmp6_data),
  .ftype = VNET_HASH_FN_TYPE_IP,
};

void
fill_buffers (vlib_main_t *vm, u32 *buffer_indices, u8 *data, u32 data_size,
	      u32 n_buffers)
{
  int i, j;
  u64 seed = clib_cpu_time_now ();
  for (i = 0; i < n_buffers; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, buffer_indices[i]);
      clib_memcpy_fast (b->data, data, data_size);
      b->current_data = 0;
      for (j = data_size; j < HASH_TEST_DATA_SIZE; j += 8)
	*(u64 *) (b->data + j) = 1 + random_u64 (&seed);
      b->current_length = HASH_TEST_DATA_SIZE;
    }
}

static clib_error_t *
test_hash_perf (vlib_main_t *vm, hash_test_main_t *htm)
{
  clib_error_t *err = 0;
  u32 n_buffers, n_alloc = 0, warmup_rounds, rounds;
  u32 *buffer_indices = 0;
  u64 t0[5], t1[5];
  vnet_hash_fn_t hf;
  hash_test_data_t *hash_test_data = htm->hash_test_data;
  void **p = 0;
  int i, j;

  rounds = htm->rounds ? htm->rounds : 100;
  n_buffers = htm->n_buffers ? htm->n_buffers : 256;
  warmup_rounds = htm->warmup_rounds ? htm->warmup_rounds : 100;

  vec_validate_aligned (p, n_buffers - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (buffer_indices, n_buffers - 1, CLIB_CACHE_LINE_BYTES);
  n_alloc = vlib_buffer_alloc (vm, buffer_indices, n_buffers);
  if (n_alloc != n_buffers)
    {
      err = clib_error_return (0, "buffer alloc failure");
      goto done;
    }

  vlib_cli_output (vm,
		   "%s: n_buffers %u rounds %u "
		   "warmup-rounds %u",
		   htm->hash_name, n_buffers, rounds, warmup_rounds);
  vlib_cli_output (vm, "   cpu-freq %.2f GHz",
		   (f64) vm->clib_time.clocks_per_second * 1e-9);

  while (hash_test_data)
    {
      fill_buffers (vm, buffer_indices, hash_test_data->data,
		    hash_test_data->data_size, n_buffers);

      for (i = 0; i < n_buffers; i++)
	{
	  vlib_buffer_t *b = vlib_get_buffer (vm, buffer_indices[i]);
	  p[i] = vlib_buffer_get_current (b);
	}

      hf =
	vnet_hash_function_from_name (htm->hash_name, hash_test_data->ftype);

      if (!hf)
	{
	  err = clib_error_return (0, "wrong hash name");
	  goto done;
	}

      for (i = 0; i < 5; i++)
	{
	  u32 h[n_buffers];
	  for (j = 0; j < warmup_rounds; j++)
	    {
	      hf (p, h, n_buffers);
	    }

	  t0[i] = clib_cpu_time_now ();
	  for (j = 0; j < rounds; j++)
	    hf (p, h, n_buffers);
	  t1[i] = clib_cpu_time_now ();
	}

      vlib_cli_output (
	vm, "===========================================================");
      vlib_cli_output (vm, " Test: %s", hash_test_data->description);
      vlib_cli_output (
	vm, "===========================================================");
      for (i = 0; i < 5; i++)
	{
	  f64 tpp1 = (f64) (t1[i] - t0[i]) / (n_buffers * rounds);
	  f64 Mpps1 = vm->clib_time.clocks_per_second * 1e-6 / tpp1;

	  vlib_cli_output (vm, "%-2u: %.03f ticks/packet, %.02f Mpps\n", i + 1,
			   tpp1, Mpps1);
	}
      hash_test_data = hash_test_data->next;
    }

done:
  if (n_alloc)
    vlib_buffer_free (vm, buffer_indices, n_alloc);

  vec_free (p);
  vec_free (buffer_indices);
  return err;
}

/* Deterministic checks for hash-eth-l23 and hash-eth-l34.
 *
 * Both functions call locate_ethertype() to find the ethertype past the VLAN
 * tags and must then read the IP header that follows that ethertype. A tagged
 * IPv6 frame used to be read from (eth + 1) instead, which handed the VLAN tag
 * to the hash as if it were the IPv6 header, so one flow hashed differently on
 * a tagged port than on an untagged one. These checks compare a tagged frame
 * against the untagged frame of the same flow, and pin the IPv4 and untagged
 * behaviour the fix must leave alone.
 */

typedef enum
{
  HASH_ETH_UNTAGGED,
  HASH_ETH_VLAN,
  HASH_ETH_QINQ,
} hash_eth_tagging_t;

typedef enum
{
  HASH_ETH_IP4,
  HASH_ETH_IP6,
} hash_eth_family_t;

typedef struct
{
  hash_eth_family_t family;
  hash_eth_tagging_t tagging;
  /* Set to put a hop-by-hop header in front of the UDP header (IPv6 only). */
  u8 hop_by_hop;
  /* IPv6 addresses, network order in memory, as the hash reads them. */
  u8 src6[16];
  u8 dst6[16];
  /* IPv4 addresses, network order in memory, as the hash reads them. */
  u32 src4;
  u32 dst4;
  u16 sport, dport;
  /* Payload bytes after the UDP header. */
  u32 payload;
} hash_eth_flow_t;

/* Both forms of a frame carry the same MAC addresses: the L23 and L34 hashes
 * fold the MACs into the result, so a tag that moved them would mask the
 * header offset under test. */
static const u8 hash_eth_dst_mac[6] = { 0x02, 0xfe, 0x39, 0xe5, 0x09, 0x8f };
static const u8 hash_eth_src_mac[6] = { 0x02, 0xfe, 0x2d, 0x18, 0x63, 0x18 };

/* Lay out one frame from the first byte of the ethernet header and return its
 * length. Each tag writes its own type first and then hands the address of the
 * next type field to the header that follows, so the inner ethertype ends up at
 * the address locate_ethertype () returns for this tag stack and the IP header
 * starts right after it, where both hash functions read it. */
static u32
hash_eth_frame_build (u8 *frame, hash_eth_flow_t *flow)
{
  ethernet_header_t *eth;
  ethernet_vlan_header_t *vlan;
  ip6_hop_by_hop_header_t *hbh;
  udp_header_t *udp;
  ip6_header_t *ip6;
  ip4_header_t *ip4;
  u16 *type_p;
  u32 l4_size, length;

  clib_memset (frame, 0, HASH_TEST_FRAME_SIZE);
  eth = (ethernet_header_t *) frame;
  clib_memcpy_fast (eth->dst_address, hash_eth_dst_mac, 6);
  clib_memcpy_fast (eth->src_address, hash_eth_src_mac, 6);
  type_p = &eth->type;

  if (flow->tagging == HASH_ETH_QINQ)
    {
      *type_p = clib_host_to_net_u16 (ETHERNET_TYPE_DOT1AD);
      vlan = (ethernet_vlan_header_t *) (type_p + 1);
      vlan->priority_cfi_and_id = clib_host_to_net_u16 (200);
      type_p = &vlan->type;
    }
  if (flow->tagging != HASH_ETH_UNTAGGED)
    {
      *type_p = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
      vlan = (ethernet_vlan_header_t *) (type_p + 1);
      vlan->priority_cfi_and_id = clib_host_to_net_u16 (100);
      type_p = &vlan->type;
    }

  l4_size = sizeof (udp_header_t) + flow->payload;
  if (flow->hop_by_hop)
    l4_size += sizeof (ip6_hop_by_hop_header_t) + 6;

  if (flow->family == HASH_ETH_IP6)
    {
      *type_p = clib_host_to_net_u16 (ETHERNET_TYPE_IP6);
      ip6 = (ip6_header_t *) (type_p + 1);
      ip6->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (6 << 28);
      ip6->payload_length = clib_host_to_net_u16 (l4_size);
      ip6->hop_limit = 64;
      clib_memcpy_fast (&ip6->src_address, flow->src6, sizeof (ip6->src_address));
      clib_memcpy_fast (&ip6->dst_address, flow->dst6, sizeof (ip6->dst_address));
      length = (u8 *) (ip6 + 1) - frame;
      if (flow->hop_by_hop)
	{
	  /* hash_eth_l34_inline() steps past a hop-by-hop header by
	   * (length + 1) << 3, so with length 0 the UDP header sits 8 bytes
	   * after the start of the hop-by-hop header. The six bytes of the
	   * options field in that first unit stay zero. */
	  ip6->protocol = IP_PROTOCOL_IP6_HOP_BY_HOP_OPTIONS;
	  hbh = (ip6_hop_by_hop_header_t *) (ip6 + 1);
	  hbh->protocol = IP_PROTOCOL_UDP;
	  hbh->length = 0;
	  udp = (udp_header_t *) ((u8 *) hbh + 8);
	}
      else
	{
	  ip6->protocol = IP_PROTOCOL_UDP;
	  udp = (udp_header_t *) (ip6 + 1);
	}
    }
  else
    {
      *type_p = clib_host_to_net_u16 (ETHERNET_TYPE_IP4);
      ip4 = (ip4_header_t *) (type_p + 1);
      ip4->ip_version_and_header_length = IP4_VERSION_AND_HEADER_LENGTH_NO_OPTIONS;
      ip4->length = clib_host_to_net_u16 (sizeof (*ip4) + l4_size);
      ip4->ttl = 64;
      ip4->protocol = IP_PROTOCOL_UDP;
      ip4->src_address.data_u32 = flow->src4;
      ip4->dst_address.data_u32 = flow->dst4;
      udp = (udp_header_t *) (ip4 + 1);
      length = (u8 *) (ip4 + 1) - frame;
    }

  udp->src_port = clib_host_to_net_u16 (flow->sport);
  udp->dst_port = clib_host_to_net_u16 (flow->dport);
  udp->length = clib_host_to_net_u16 (sizeof (*udp) + flow->payload);

  return length + l4_size;
}

static u32
hash_eth_flow_hash (vnet_hash_fn_t fn, hash_eth_flow_t *flow)
{
  u8 frame[HASH_TEST_FRAME_SIZE];
  u32 length, hash;
  void *p = frame;

  length = hash_eth_frame_build (frame, flow);
  /* The hop-by-hop case pads the options field out to the 8-octet unit, so the
   * length the builder returns is the frame size, not the offset of its end. */
  ASSERT (length <= HASH_TEST_FRAME_SIZE);
  fn (&p, &hash, 1);
  return hash;
}

/* Append one failure to the report and count it. Each failure is printed as
 * it is found, because the CLI keeps only the first error of a returned chain
 * and would drop the rest. */
static void
hash_eth_expect_same (vlib_main_t *vm, u32 *failures, vnet_hash_fn_t fn, hash_eth_flow_t *base,
		      hash_eth_flow_t *variant, const char *hash_name, const char *what)
{
  u32 expected, actual;

  expected = hash_eth_flow_hash (fn, base);
  actual = hash_eth_flow_hash (fn, variant);
  if (actual == expected)
    return;
  (*failures)++;
  vlib_cli_output (vm, "%s: %s: expected hash 0x%08x, got 0x%08x", hash_name, what, expected,
		   actual);
}

/* Run every check for one hash function and return the number of failures.
 * Both functions take the same checks, because the defect was the same header
 * offset in both of them. */
static u32
hash_eth_run_checks (vlib_main_t *vm, vnet_hash_fn_t fn, const char *hash_name)
{
  static const u8 src6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
  static const u8 dst6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
  static const u32 lengths[] = { 8, 24, 64, 132 };
  /* Every tag stack the length loop compares against the reference. */
  static const hash_eth_tagging_t taggings[] = { HASH_ETH_UNTAGGED, HASH_ETH_VLAN, HASH_ETH_QINQ };
  static const char *tagging_names[] = { "untagged", "single VLAN", "QinQ" };
  hash_eth_flow_t base, variant, other;
  u32 failures = 0;
  u32 i;

  /* One IPv6 UDP flow, untagged, is the reference. */
  clib_memset (&base, 0, sizeof (base));
  base.family = HASH_ETH_IP6;
  base.tagging = HASH_ETH_UNTAGGED;
  clib_memcpy_fast (base.src6, src6, sizeof (base.src6));
  clib_memcpy_fast (base.dst6, dst6, sizeof (base.dst6));
  base.sport = 1234;
  base.dport = 5678;
  base.payload = 24;

  /* A VLAN tag and a QinQ stack must not change the hash of this flow. */
  variant = base;
  variant.tagging = HASH_ETH_VLAN;
  hash_eth_expect_same (vm, &failures, fn, &base, &variant, hash_name, "single VLAN IPv6");
  variant.tagging = HASH_ETH_QINQ;
  hash_eth_expect_same (vm, &failures, fn, &base, &variant, hash_name, "QinQ IPv6");

  /* A hop-by-hop header in front of the UDP header must not move the hash off
   * the IP header, tagged or not. */
  variant = base;
  variant.hop_by_hop = 1;
  variant.payload = 8;
  hash_eth_expect_same (vm, &failures, fn, &base, &variant, hash_name, "hop-by-hop IPv6");
  variant.tagging = HASH_ETH_QINQ;
  hash_eth_expect_same (vm, &failures, fn, &base, &variant, hash_name, "QinQ hop-by-hop IPv6");

  /* The same flow with different payload lengths must hash like the untagged
   * reference at payload 24, tagged or not: both functions cover the addresses,
   * MACs and ports only, so the payload length cannot reach the result of
   * either. Every variant is compared against that one reference rather than
   * against the untagged frame of its own length, so each length is checked on
   * its own; the untagged variant at 24 is the reference compared with itself,
   * which cannot fail. */
  for (i = 0; i < ARRAY_LEN (lengths); i++)
    {
      u32 j;

      for (j = 0; j < ARRAY_LEN (taggings); j++)
	{
	  hash_eth_flow_t length_variant;
	  char what[64];

	  length_variant = base;
	  length_variant.payload = lengths[i];
	  length_variant.tagging = taggings[j];

	  snprintf (what, sizeof (what), "payload length %u, %s", lengths[i], tagging_names[j]);
	  hash_eth_expect_same (vm, &failures, fn, &base, &length_variant, hash_name, what);
	}
    }

  /* Tagged IPv4 followed the located ethertype before the fix, because the
   * IPv4 header was read from (ethertype_p + 1) already, and must still. */
  clib_memset (&base, 0, sizeof (base));
  base.family = HASH_ETH_IP4;
  base.tagging = HASH_ETH_UNTAGGED;
  base.src4 = 0xc0a80a02;
  base.dst4 = 0xc0a80a01;
  base.sport = 1235;
  base.dport = 1235;
  base.payload = 24;

  variant = base;
  variant.tagging = HASH_ETH_VLAN;
  hash_eth_expect_same (vm, &failures, fn, &base, &variant, hash_name, "single VLAN IPv4");
  variant.tagging = HASH_ETH_QINQ;
  hash_eth_expect_same (vm, &failures, fn, &base, &variant, hash_name, "QinQ IPv4");

  /* Two tagged IPv6 flows that differ only in the destination address must not
   * collide, otherwise the checks above would pass on a constant hash. */
  other = base;
  other.family = HASH_ETH_IP6;
  other.tagging = HASH_ETH_VLAN;
  clib_memcpy_fast (other.src6, src6, sizeof (other.src6));
  clib_memcpy_fast (other.dst6, dst6, sizeof (other.dst6));

  variant = other;
  clib_memset (variant.dst6, 0, sizeof (variant.dst6));
  if (hash_eth_flow_hash (fn, &other) == hash_eth_flow_hash (fn, &variant))
    {
      failures++;
      vlib_cli_output (vm, "%s: two IPv6 flows hash alike", hash_name);
    }

  return failures;
}

static clib_error_t *
test_hash_eth_headers (vlib_main_t *vm)
{
  const char *names[] = { "hash-eth-l23", "hash-eth-l34" };
  u32 failures = 0;
  u32 i;

  for (i = 0; i < ARRAY_LEN (names); i++)
    {
      vnet_hash_fn_t fn;

      fn = vnet_hash_function_from_name (names[i], VNET_HASH_FN_TYPE_ETHERNET);
      if (!fn)
	{
	  failures++;
	  vlib_cli_output (vm, "%s is not registered", names[i]);
	  continue;
	}
      failures += hash_eth_run_checks (vm, fn, names[i]);
    }

  if (failures)
    return clib_error_return (0, "%u hash-eth header checks failed", failures);
  vlib_cli_output (vm, "test hash check: all hash-eth header checks passed");
  return 0;
}

static clib_error_t *
test_hash_command_fn (vlib_main_t *vm, unformat_input_t *input,
		      vlib_cli_command_t *cmd)
{
  hash_test_main_t *tm = &hash_test_main;
  clib_error_t *err = 0;
  int check = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	tm->verbose = 1;
      else if (unformat (input, "detail"))
	tm->verbose = 2;
      else if (unformat (input, "check"))
	check = 1;
      else if (unformat (input, "perf %s", &tm->hash_name))
	;
      else if (unformat (input, "buffers %u", &tm->n_buffers))
	;
      else if (unformat (input, "rounds %u", &tm->rounds))
	;
      else if (unformat (input, "warmup-rounds %u", &tm->warmup_rounds))
	;
      else
	{
	  err = clib_error_return (0, "unknown input '%U'",
				   format_unformat_error, input);
	  goto error;
	}
    }

  if (check)
    err = test_hash_eth_headers (vm);
  else if (tm->hash_name)
    err = test_hash_perf (vm, tm);
  else
    err = clib_error_return (0, "expected 'check' or 'perf <hash-name>'");

error:
  vec_free (tm->hash_name);

  return err;
}

VLIB_CLI_COMMAND (test_hash_command, static) = {
  .path = "test hash",
  .short_help = "test hash [check] [perf <hash-name>] [buffers <n>] "
		"[rounds <n>] [warmup-rounds <n>]",
  .function = test_hash_command_fn,
};

static clib_error_t *
hash_test_init (vlib_main_t *vm)
{
  return (0);
}

VLIB_INIT_FUNCTION (hash_test_init);
