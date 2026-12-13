#!/usr/bin/env python3

import socket
import struct
import unittest

from framework import VppTestCase, Send, Expect
from asfframework import VppTestRunner

from scapy.layers.inet import IP, TCP, checksum
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw


def verify_mss_pkt(test, rx, expected_mss):
    # check that the MSS size equals the expected value
    # and the IP and TCP checksums are correct
    tcp = rx[TCP]
    tcp_csum = tcp.chksum
    del tcp.chksum
    ip_csum = 0
    if rx.haslayer(IP):
        ip_csum = rx[IP].chksum
        del rx[IP].chksum

    opt = tcp.options
    test.assertEqual(opt[0][0], "MSS")
    test.assertEqual(opt[0][1], expected_mss)
    # recalculate checksums
    rx = rx.__class__(bytes(rx))
    tcp = rx[TCP]
    test.assertEqual(tcp_csum, tcp.chksum)
    if rx.haslayer(IP):
        test.assertEqual(ip_csum, rx[IP].chksum)


class TestMSSClamp(VppTestCase):
    """TCP MSS Clamping Test Case"""

    def setUp(self):
        super(TestMSSClamp, self).setUp()

        # create 2 pg interfaces
        self.create_pg_interfaces(range(2))

        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
            i.config_ip6()
            i.resolve_ndp()

    def tearDown(self):
        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()
        super(TestMSSClamp, self).tearDown()

    def verify_pkt(self, rx, expected_mss):
        verify_mss_pkt(self, rx, expected_mss)

    def send_and_verify_ip4(self, src_pg, dst_pg, mss, expected_mss):
        # IPv4 TCP packet with the requested MSS option.
        # from a host on src_pg to a host on dst_pg.
        p = (
            Ether(dst=src_pg.local_mac, src=src_pg.remote_mac)
            / IP(src=src_pg.remote_ip4, dst=dst_pg.remote_ip4)
            / TCP(
                sport=1234,
                dport=1234,
                flags="S",
                options=[("MSS", (mss)), ("EOL", None)],
            )
            / Raw("\xa5" * 100)
        )

        rxs = self.send_and_expect(src_pg, p * 65, dst_pg)

        for rx in rxs:
            self.verify_pkt(rx, expected_mss)

    def send_and_verify_ip6(self, src_pg, dst_pg, mss, expected_mss):
        #
        # IPv6 TCP packet with the requested MSS option.
        # from a host on src_pg to a host on dst_pg.
        #
        p = (
            Ether(dst=src_pg.local_mac, src=src_pg.remote_mac)
            / IPv6(src=src_pg.remote_ip6, dst=dst_pg.remote_ip6)
            / TCP(
                sport=1234,
                dport=1234,
                flags="S",
                options=[("MSS", (mss)), ("EOL", None)],
            )
            / Raw("\xa5" * 100)
        )

        rxs = self.send_and_expect(src_pg, p * 65, dst_pg)

        for rx in rxs:
            self.verify_pkt(rx, expected_mss)

    def send_and_expect_ip4_syn_invalid_doff(self, src_pg, dst_pg):
        # IPv4 TCP SYN packet with an invalid data offset
        # from a host on src_pg to a host on dst_pg.
        p = (
            Ether(dst=src_pg.local_mac, src=src_pg.remote_mac)
            / IP(src=src_pg.remote_ip4, dst=dst_pg.remote_ip4)
            / TCP(
                sport=1234,
                dport=1234,
                flags="S",
                dataofs=0,
                options=[("MSS", (1460)), ("EOL", None)],
            )
        )

        self.send_and_expect(src_pg, p, dst_pg)

    def send_and_expect_ip6_syn_invalid_doff(self, src_pg, dst_pg):
        #
        # IPv6 TCP SYN packet with an invalid data offset
        # from a host on src_pg to a host on dst_pg.
        #
        p = (
            Ether(dst=src_pg.local_mac, src=src_pg.remote_mac)
            / IPv6(src=src_pg.remote_ip6, dst=dst_pg.remote_ip6, nh=6)
            / TCP(
                sport=1234,
                dport=1234,
                flags="S",
                dataofs=0,
                options=[("MSS", (1460)), ("EOL", None)],
            )
        )

        self.send_and_expect(src_pg, p, dst_pg)

    def test_tcp_mss_clamping_ip4_tx(self):
        """IP4 TCP MSS Clamping TX"""

        # enable the TCP MSS clamping feature to lower the MSS to 1424.
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=1424,
            ipv6_mss=0,
            ipv4_direction=3,
            ipv6_direction=0,
        )

        # Verify that the feature is enabled.
        rv, reply = self.vapi.mss_clamp_get(sw_if_index=self.pg1.sw_if_index)
        self.assertEqual(reply[0].ipv4_mss, 1424)
        self.assertEqual(reply[0].ipv4_direction, 3)

        # Send syn packets and verify that the MSS value is lowered.
        self.send_and_verify_ip4(self.pg0, self.pg1, 1460, 1424)

        # check the stats
        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip4-out/clamped")
        self.assertEqual(sum(stats), 65)

        # Send syn packets with small enough MSS values and verify they are
        # unchanged.
        self.send_and_verify_ip4(self.pg0, self.pg1, 1400, 1400)

        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip4-out/clamped")
        self.assertEqual(sum(stats), 65)

        # Send malformed SYN and verify that the MSS clamp success counter is not incremented.
        self.send_and_expect_ip4_syn_invalid_doff(self.pg0, self.pg1)

        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip4-out/clamped")
        self.assertEqual(
            sum(stats),
            65,
            "malformed SYN must not increment MSS clamp success counter",
        )

        # enable the the feature only in TX direction
        # and change the max MSS value
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=1420,
            ipv6_mss=0,
            ipv4_direction=2,
            ipv6_direction=0,
        )

        # Send syn packets and verify that the MSS value is lowered.
        self.send_and_verify_ip4(self.pg0, self.pg1, 1460, 1420)

        # enable the the feature only in RX direction
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=1424,
            ipv6_mss=0,
            ipv4_direction=1,
            ipv6_direction=0,
        )

        # Send the packets again and ensure they are unchanged.
        self.send_and_verify_ip4(self.pg0, self.pg1, 1460, 1460)

        # disable the feature
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=0,
            ipv4_direction=0,
            ipv6_direction=0,
        )

        # Send the packets again and ensure they are unchanged.
        self.send_and_verify_ip4(self.pg0, self.pg1, 1460, 1460)

    def test_tcp_mss_clamping_ip4_rx(self):
        """IP4 TCP MSS Clamping RX"""

        # enable the TCP MSS clamping feature to lower the MSS to 1424.
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=1424,
            ipv6_mss=0,
            ipv4_direction=3,
            ipv6_direction=0,
        )

        # Verify that the feature is enabled.
        rv, reply = self.vapi.mss_clamp_get(sw_if_index=self.pg1.sw_if_index)
        self.assertEqual(reply[0].ipv4_mss, 1424)
        self.assertEqual(reply[0].ipv4_direction, 3)

        # Send syn packets and verify that the MSS value is lowered.
        self.send_and_verify_ip4(self.pg1, self.pg0, 1460, 1424)

        # check the stats
        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip4-in/clamped")
        self.assertEqual(sum(stats), 65)

        # Send syn packets with small enough MSS values and verify they are
        # unchanged.
        self.send_and_verify_ip4(self.pg1, self.pg0, 1400, 1400)

        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip4-in/clamped")
        self.assertEqual(sum(stats), 65)

        # Send malformed SYN and verify that the MSS clamp success counter is not incremented.
        self.send_and_expect_ip4_syn_invalid_doff(self.pg1, self.pg0)

        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip4-in/clamped")
        self.assertEqual(
            sum(stats),
            65,
            "malformed SYN must not increment MSS clamp success counter",
        )

        # enable the the feature only in RX direction
        # and change the max MSS value
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=1420,
            ipv6_mss=0,
            ipv4_direction=1,
            ipv6_direction=0,
        )

        # Send syn packets and verify that the MSS value is lowered.
        self.send_and_verify_ip4(self.pg1, self.pg0, 1460, 1420)

        # enable the the feature only in TX direction
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=1424,
            ipv6_mss=0,
            ipv4_direction=2,
            ipv6_direction=0,
        )

        # Send the packets again and ensure they are unchanged.
        self.send_and_verify_ip4(self.pg1, self.pg0, 1460, 1460)

        # disable the feature
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=0,
            ipv4_direction=0,
            ipv6_direction=0,
        )

        # Send the packets again and ensure they are unchanged.
        self.send_and_verify_ip4(self.pg1, self.pg0, 1460, 1460)

    def test_tcp_mss_clamping_ip6_tx(self):
        """IP6 TCP MSS Clamping TX"""

        # enable the TCP MSS clamping feature to lower the MSS to 1424.
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=1424,
            ipv4_direction=0,
            ipv6_direction=3,
        )

        # Verify that the feature is enabled.
        rv, reply = self.vapi.mss_clamp_get(sw_if_index=self.pg1.sw_if_index)
        self.assertEqual(reply[0].ipv6_mss, 1424)
        self.assertEqual(reply[0].ipv6_direction, 3)

        # Send syn packets and verify that the MSS value is lowered.
        self.send_and_verify_ip6(self.pg0, self.pg1, 1460, 1424)

        # check the stats
        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip6-out/clamped")
        self.assertEqual(sum(stats), 65)

        # Send syn packets with small enough MSS values and verify they are
        # unchanged.
        self.send_and_verify_ip6(self.pg0, self.pg1, 1400, 1400)

        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip6-out/clamped")
        self.assertEqual(sum(stats), 65)

        # Send malformed SYN and verify that the MSS clamp success counter is not incremented.
        self.send_and_expect_ip6_syn_invalid_doff(self.pg0, self.pg1)

        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip6-out/clamped")
        self.assertEqual(
            sum(stats),
            65,
            "malformed SYN must not increment MSS clamp success counter",
        )

        # enable the the feature only in TX direction
        # and change the max MSS value
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=1420,
            ipv4_direction=0,
            ipv6_direction=2,
        )

        # Send syn packets and verify that the MSS value is lowered.
        self.send_and_verify_ip6(self.pg0, self.pg1, 1460, 1420)

        # enable the the feature only in RX direction
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=1424,
            ipv4_direction=0,
            ipv6_direction=1,
        )

        # Send the packets again and ensure they are unchanged.
        self.send_and_verify_ip6(self.pg0, self.pg1, 1460, 1460)

        # disable the feature
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=0,
            ipv4_direction=0,
            ipv6_direction=0,
        )

        # Send the packets again and ensure they are unchanged.
        self.send_and_verify_ip6(self.pg0, self.pg1, 1460, 1460)

    def test_tcp_mss_clamping_ip6_rx(self):
        """IP6 TCP MSS Clamping RX"""

        # enable the TCP MSS clamping feature to lower the MSS to 1424.
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=1424,
            ipv4_direction=0,
            ipv6_direction=3,
        )

        # Verify that the feature is enabled.
        rv, reply = self.vapi.mss_clamp_get(sw_if_index=self.pg1.sw_if_index)
        self.assertEqual(reply[0].ipv6_mss, 1424)
        self.assertEqual(reply[0].ipv6_direction, 3)

        # Send syn packets and verify that the MSS value is lowered.
        self.send_and_verify_ip6(self.pg1, self.pg0, 1460, 1424)

        # check the stats
        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip6-in/clamped")
        self.assertEqual(sum(stats), 65)

        # Send syn packets with small enough MSS values and verify they are
        # unchanged.
        self.send_and_verify_ip6(self.pg1, self.pg0, 1400, 1400)

        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip6-in/clamped")
        self.assertEqual(sum(stats), 65)

        # Send malformed SYN and verify that the MSS clamp success counter is not incremented.
        self.send_and_expect_ip6_syn_invalid_doff(self.pg1, self.pg0)

        stats = self.statistics.get_counter("/err/tcp-mss-clamping-ip6-in/clamped")
        self.assertEqual(
            sum(stats),
            65,
            "malformed SYN must not increment MSS clamp success counter",
        )

        # enable the the feature only in RX direction
        # and change the max MSS value
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=1420,
            ipv4_direction=0,
            ipv6_direction=1,
        )

        # Send syn packets and verify that the MSS value is lowered.
        self.send_and_verify_ip6(self.pg1, self.pg0, 1460, 1420)

        # enable the the feature only in TX direction
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=1424,
            ipv4_direction=0,
            ipv6_direction=2,
        )

        # Send the packets again and ensure they are unchanged.
        self.send_and_verify_ip6(self.pg1, self.pg0, 1460, 1460)

        # disable the feature
        self.vapi.mss_clamp_enable_disable(
            self.pg1.sw_if_index,
            ipv4_mss=0,
            ipv6_mss=0,
            ipv4_direction=0,
            ipv6_direction=0,
        )

        # Send the packets again and ensure they are unchanged.
        self.send_and_verify_ip6(self.pg1, self.pg0, 1460, 1460)


class TestMSSClampMixedTxEgress(VppTestCase):
    """TCP MSS clamping of a TX batch that spans two egress interfaces

    Packets entering on one interface are forwarded to two egress
    interfaces, so a single output feature arc frame carries packets of
    both interfaces. The clamp node handles such a frame two packets at a
    time, and each packet must be clamped to the limit configured on its
    own egress interface.
    """

    PG1_IPV4_MSS = 1424
    PG2_IPV4_MSS = 1400
    PG1_IPV6_MSS = 1424
    PG2_IPV6_MSS = 1400

    def setUp(self):
        super().setUp()

        # pg1 and pg2 are both reached through pg0
        self.create_pg_interfaces(range(3))

        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
            i.config_ip6()
            i.resolve_ndp()

    def tearDown(self):
        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()
        super().tearDown()

    def configure_tx_clamp(self, sw_if_index, ipv4_mss, ipv6_mss):
        self.vapi.mss_clamp_enable_disable(
            sw_if_index,
            ipv4_mss=ipv4_mss,
            ipv6_mss=ipv6_mss,
            ipv4_direction=2 if ipv4_mss else 0,
            ipv6_direction=2 if ipv6_mss else 0,
        )

    def create_ip4_syn(self, dst_pg):
        # IPv4 TCP SYN from the host on pg0 to the host on dst_pg
        return (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=self.pg0.remote_ip4, dst=dst_pg.remote_ip4)
            / TCP(
                sport=1234,
                dport=1234,
                flags="S",
                options=[("MSS", (1460)), ("EOL", None)],
            )
            / Raw("\xa5" * 100)
        )

    def create_ip6_syn(self, dst_pg):
        # IPv6 TCP SYN from the host on pg0 to the host on dst_pg
        return (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IPv6(src=self.pg0.remote_ip6, dst=dst_pg.remote_ip6)
            / TCP(
                sport=1234,
                dport=1234,
                flags="S",
                options=[("MSS", (1460)), ("EOL", None)],
            )
            / Raw("\xa5" * 100)
        )

    def send_mixed_and_verify(self, create_syn, counter_path, expected_mss_by_dst):
        # Alternating the egress interface keeps every pair of packets the
        # clamp node takes from a frame mixed, wherever the frame is split.
        to_pg1 = create_syn(self.pg1)
        to_pg2 = create_syn(self.pg2)
        packets = [to_pg1, to_pg2] * 66
        packets_per_egress = len(packets) // 2

        clamped_before = self.statistics.get_err_counter(counter_path)

        captures = self.send_and_expect_multi(
            send=[Send(self.pg0, packets)],
            expect=[
                Expect(self.pg1, packets_per_egress),
                Expect(self.pg2, packets_per_egress),
            ],
        )

        # The clamp node counted every packet, it saw the whole batch.
        clamped = self.statistics.get_err_counter(counter_path) - clamped_before
        self.assertEqual(clamped, len(packets))

        for capture in captures:
            for rx in capture.packets:
                dst = rx[IP].dst if rx.haslayer(IP) else rx[IPv6].dst
                verify_mss_pkt(self, rx, expected_mss_by_dst[dst])

    def test_tcp_mss_clamping_ip4_tx_mixed_egress(self):
        """IP4 TCP MSS Clamping TX with two egress interfaces"""

        self.configure_tx_clamp(self.pg1.sw_if_index, self.PG1_IPV4_MSS, 0)
        self.configure_tx_clamp(self.pg2.sw_if_index, self.PG2_IPV4_MSS, 0)

        self.send_mixed_and_verify(
            self.create_ip4_syn,
            "/err/tcp-mss-clamping-ip4-out/clamped",
            {
                self.pg1.remote_ip4: self.PG1_IPV4_MSS,
                self.pg2.remote_ip4: self.PG2_IPV4_MSS,
            },
        )

    def test_tcp_mss_clamping_ip6_tx_mixed_egress(self):
        """IP6 TCP MSS Clamping TX with two egress interfaces"""

        self.configure_tx_clamp(self.pg1.sw_if_index, 0, self.PG1_IPV6_MSS)
        self.configure_tx_clamp(self.pg2.sw_if_index, 0, self.PG2_IPV6_MSS)

        self.send_mixed_and_verify(
            self.create_ip6_syn,
            "/err/tcp-mss-clamping-ip6-out/clamped",
            {
                self.pg1.remote_ip6: self.PG1_IPV6_MSS,
                self.pg2.remote_ip6: self.PG2_IPV6_MSS,
            },
        )


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
