#!/usr/bin/env python3
import time
import unittest
from ipaddress import IPv4Address

from scapy.layers.inet import UDP

from config import config
from framework import VppTestCase
from ipfix import IPFIX, Template
from test_flowprobe import VppCFLOW
from vpp_papi import VppEnum
from vpp_pg_interface import CaptureTimeoutError


class TestIpfixExporter(VppTestCase):
    """Ipfix Exporter Tests"""

    def setUp(self):
        super(TestIpfixExporter, self).setUp()
        self.create_pg_interfaces(range(4))
        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
            i.config_ip6()
            i.resolve_ndp()
            i.disable_ipv6_ra()

    def tearDown(self):
        super(TestIpfixExporter, self).tearDown()
        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()

    def find_exp_by_collector_addr(self, exporters, addr):
        """Find the exporter in the list of exportes with the given  addr"""

        for exp in exporters:
            if exp.collector_address == IPv4Address(addr):
                return exp
        return None

    def verify_exporter_detail(
        self, exp, collector_addr, src_addr, collector_port=4739, mtu=1400, interval=20
    ):
        self.assertTrue(exp is not None)
        self.assert_equal(exp.collector_address, collector_addr)
        self.assert_equal(exp.src_address, src_addr)
        self.assert_equal(exp.collector_port, collector_port)
        self.assert_equal(exp.path_mtu, mtu)
        self.assert_equal(exp.template_interval, interval)

    def capture_template_stream(self, timeout=5):
        packet = self.pg0.wait_for_packet(
            timeout=timeout, filter_out_fn=lambda packet: not packet.haslayer(Template)
        )
        return packet[IPFIX].observationDomainID, packet[UDP].sport

    def configure_exporter(self, collector_addr, interval):
        self.vapi.set_ipfix_exporter(
            collector_address=collector_addr,
            src_address=self.pg0.local_ip4,
            collector_port=4739,
            path_mtu=512,
            template_interval=interval,
        )

    def ensure_classify_stream(self):
        """Return the classify stream pair, configuring the default if unset

        The dump reports a zero port until a stream has been configured, and
        the set handler skips the stream lookup for that case. Calling it while
        the dump reports a pair instead makes the handler resolve that stored
        pair, which asserts when the corresponding report no longer exists.
        """
        stream = self.vapi.ipfix_classify_stream_dump()[0]
        if stream.src_port:
            return stream.domain_id, stream.src_port
        self.vapi.set_ipfix_classify_stream(domain_id=1, src_port=4739)
        return 1, 4739

    def add_classify_table(self):
        """Allocate the classify table used by the ip4/udp report"""
        mask = b"\x00" * 26 + b"\xff" * 12 + b"\x00" * 10
        table_args = dict(mask=mask, mask_len=len(mask), match_n_vectors=3)
        table = self.vapi.classify_add_del_table(
            is_add=True, **table_args
        ).new_table_index
        return table, table_args

    def add_classify_report(self, table):
        """Register an ip4/udp classify report on the first exporter"""
        stream = self.ensure_classify_stream()
        self.vapi.cli(f"ipfix classify table add {table} ip4 udp")
        return stream

    def remove_classify_report(self, table):
        self.vapi.cli(f"ipfix classify table del {table} ip4 udp")

    def remove_classify_table(self, table, table_args):
        self.vapi.classify_add_del_table(is_add=False, table_index=table, **table_args)

    def test_classify_tables_dump_reports_configured_values(self):
        """Classify stream and table dumps report the configured values"""

        # without a collector the reporting process disables itself when it
        # visits the new report, which would break every later test
        self.configure_exporter(self.pg0.remote_ip4, 20)
        table, table_args = self.add_classify_table()
        try:
            stream = self.add_classify_report(table)
            try:
                details = self.vapi.ipfix_classify_stream_dump()
                self.assertEqual(len(details), 1)
                self.assertEqual((details[0].domain_id, details[0].src_port), stream)

                tables = {t.table_id: t for t in self.vapi.ipfix_classify_table_dump()}
                self.assertIn(table, tables)
                self.assertEqual(
                    tables[table].ip_version,
                    VppEnum.vl_api_address_family_t.ADDRESS_IP4,
                )
                self.assertEqual(
                    tables[table].transport_protocol,
                    VppEnum.vl_api_ip_proto_t.IP_API_PROTO_UDP,
                )
            finally:
                self.remove_classify_report(table)

            # deleting the report unregisters its table from the dump
            tables = {t.table_id: t for t in self.vapi.ipfix_classify_table_dump()}
            self.assertNotIn(table, tables)
        finally:
            self.remove_classify_table(table, table_args)

    def test_classify_table_add_del_replies_with_table_reply(self):
        """Direct classify table add and delete answer their own reply"""

        self.configure_exporter(self.pg0.remote_ip4, 20)
        self.ensure_classify_stream()
        table, table_args = self.add_classify_table()

        def table_add_del(is_add):
            return self.vapi.ipfix_classify_table_add_del(
                table_id=table,
                ip_version=VppEnum.vl_api_address_family_t.ADDRESS_IP4,
                transport_protocol=VppEnum.vl_api_ip_proto_t.IP_API_PROTO_UDP,
                is_add=is_add,
            )

        def dumped_tables():
            return {t.table_id for t in self.vapi.ipfix_classify_table_dump()}

        try:
            # both reply messages carry only context and retval, so checking
            # the decoded type is what distinguishes them
            reply = table_add_del(is_add=True)
            self.assertEqual(type(reply).__name__, "ipfix_classify_table_add_del_reply")
            self.assertIn(table, dumped_tables())

            reply = table_add_del(is_add=False)
            self.assertEqual(type(reply).__name__, "ipfix_classify_table_add_del_reply")
            self.assertNotIn(table, dumped_tables())
        finally:
            if table in dumped_tables():
                table_add_del(is_add=False)
            self.remove_classify_table(table, table_args)

    def test_template_wakeup_keeps_earliest_deadline(self):
        """A report-less exporter keeps the earliest template deadline"""

        self.pg_enable_capture([self.pg0])
        self.configure_exporter(self.pg0.remote_ip4, 2)
        extra_exporter = dict(
            collector_address=self.pg1.remote_ip4,
            src_address=self.pg0.local_ip4,
            collector_port=4739,
            path_mtu=512,
            template_interval=20,
        )
        table, table_args = self.add_classify_table()
        try:
            stream = self.add_classify_report(table)
            try:
                self.vapi.cli("ipfix flush")
                self.assertEqual(self.capture_template_stream(), stream)
                # with the report in place the 2s interval drives the resends
                self.assertEqual(self.capture_template_stream(timeout=3.5), stream)
                # adding an exporter without reports used to reset the wakeup
                # to the 5s default in every loop iteration that visited it, so
                # the resend must still follow the 2s interval
                self.vapi.ipfix_exporter_create_delete(is_create=True, **extra_exporter)
                try:
                    self.vapi.cli("ipfix flush")
                    self.assertEqual(self.capture_template_stream(timeout=3.5), stream)
                    self.assertEqual(self.capture_template_stream(timeout=3.5), stream)
                finally:
                    self.vapi.ipfix_exporter_create_delete(
                        is_create=False, **extra_exporter
                    )
            finally:
                self.remove_classify_report(table)
        finally:
            self.remove_classify_table(table, table_args)

    def count_templates(self, window, limit):
        """Count template packets captured within one window of seconds"""
        deadline = time.time() + window
        count = 0
        while count < limit:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            try:
                self.capture_template_stream(timeout=remaining)
            except CaptureTimeoutError:
                break
            count += 1
        return count

    def test_zero_template_interval_keeps_default_cadence(self):
        """A zero template interval does not spin the reporting process"""

        self.pg_enable_capture([self.pg0])
        self.configure_exporter(self.pg0.remote_ip4, 0)
        table, table_args = self.add_classify_table()
        try:
            stream = self.add_classify_report(table)
            try:
                self.vapi.cli("ipfix flush")
                self.assertEqual(self.capture_template_stream(), stream)
                # a spinning process would emit templates without pause; the
                # fixed cadence yields at most the flush-triggered one here
                self.assertLessEqual(self.count_templates(window=1, limit=4), 1)
                exporters = self.vapi.ipfix_exporter_dump()
                exp = self.find_exp_by_collector_addr(exporters, self.pg0.remote_ip4)
                self.verify_exporter_detail(
                    exp,
                    IPv4Address(self.pg0.remote_ip4),
                    IPv4Address(self.pg0.local_ip4),
                    mtu=512,
                    interval=0,
                )
            finally:
                self.remove_classify_report(table)
        finally:
            self.remove_classify_table(table, table_args)

    @unittest.skipIf(
        "flowprobe" in config.excluded_plugins, "Exclude Flowprobe plugin tests"
    )
    def test_classify_stream_update(self):
        """Changing the classify stream refreshes only its export template"""
        self.pg_enable_capture([self.pg0])
        template_interval = 15
        flowprobe = VppCFLOW(test=self, layer="l2", timeout=template_interval)
        flowprobe.add_vpp_config()
        try:
            self.assertEqual(self.capture_template_stream(), (1, 4739))
            self.vapi.set_ipfix_classify_stream(domain_id=10, src_port=4740)
            mask = b"\x00" * 26 + b"\xff" * 12 + b"\x00" * 10
            table_args = dict(mask=mask, mask_len=len(mask), match_n_vectors=3)
            table = self.vapi.classify_add_del_table(
                is_add=True, **table_args
            ).new_table_index
            try:
                self.vapi.cli(f"ipfix classify table add {table} ip4 udp")
                try:
                    self.vapi.cli("ipfix flush")
                    self.assertEqual(self.capture_template_stream(), (10, 4740))

                    self.vapi.set_ipfix_classify_stream(domain_id=20, src_port=4741)
                    self.vapi.cli("ipfix flush")
                    self.assertEqual(self.capture_template_stream(), (20, 4741))
                    self.assertEqual(
                        self.capture_template_stream(timeout=template_interval + 5),
                        (1, 4739),
                    )
                finally:
                    self.vapi.cli(f"ipfix classify table del {table} ip4 udp")
            finally:
                self.vapi.classify_add_del_table(
                    is_add=False, table_index=table, **table_args
                )
        finally:
            flowprobe.remove_vpp_config()

    def test_create_multipe_exporters(self):
        """test that we can create and dump multiple exporters"""

        mtu = 1400
        interval = 20
        port = 4739

        # Old API - always gives us pool index 0.
        self.vapi.set_ipfix_exporter(
            collector_address=self.pg1.remote_ip4,
            src_address=self.pg0.local_ip4,
            collector_port=4739,
            path_mtu=mtu,
            template_interval=interval,
        )

        exporters = self.vapi.ipfix_exporter_dump()
        exp = self.find_exp_by_collector_addr(exporters, self.pg1.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg1.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )

        exporters = list(self.vapi.vpp.details_iter(self.vapi.ipfix_all_exporter_get))
        exp = self.find_exp_by_collector_addr(exporters, self.pg1.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg1.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )

        # create a 2nd exporter
        self.vapi.ipfix_exporter_create_delete(
            collector_address=self.pg2.remote_ip4,
            src_address=self.pg0.local_ip4,
            collector_port=4739,
            path_mtu=mtu,
            template_interval=interval,
            is_create=True,
        )

        exporters = list(self.vapi.vpp.details_iter(self.vapi.ipfix_all_exporter_get))
        self.assertTrue(len(exporters) == 2)
        exp = self.find_exp_by_collector_addr(exporters, self.pg1.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg1.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )
        exp = self.find_exp_by_collector_addr(exporters, self.pg2.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg2.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )

        # Create a 3rd exporter
        self.vapi.ipfix_exporter_create_delete(
            collector_address=self.pg3.remote_ip4,
            src_address=self.pg0.local_ip4,
            collector_port=4739,
            path_mtu=mtu,
            template_interval=interval,
            is_create=True,
        )

        exporters = list(self.vapi.vpp.details_iter(self.vapi.ipfix_all_exporter_get))
        self.assertTrue(len(exporters) == 3)
        exp = self.find_exp_by_collector_addr(exporters, self.pg1.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg1.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )
        exp = self.find_exp_by_collector_addr(exporters, self.pg2.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg2.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )
        exp = self.find_exp_by_collector_addr(exporters, self.pg3.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg3.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )

        # Modify the 2nd exporter.
        self.vapi.ipfix_exporter_create_delete(
            collector_address=self.pg2.remote_ip4,
            src_address=self.pg0.local_ip4,
            collector_port=4739,
            path_mtu=mtu + 1,
            template_interval=interval + 1,
            is_create=True,
        )

        exporters = list(self.vapi.vpp.details_iter(self.vapi.ipfix_all_exporter_get))
        self.assertTrue(len(exporters) == 3)
        exp = self.find_exp_by_collector_addr(exporters, self.pg1.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg1.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )
        exp = self.find_exp_by_collector_addr(exporters, self.pg2.remote_ip4)
        self.verify_exporter_detail(
            exp,
            IPv4Address(self.pg2.remote_ip4),
            IPv4Address(self.pg0.local_ip4),
            mtu=mtu + 1,
            interval=interval + 1,
        )
        exp = self.find_exp_by_collector_addr(exporters, self.pg3.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg3.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )

        # Delete 2nd exporter
        self.vapi.ipfix_exporter_create_delete(
            collector_address=self.pg2.remote_ip4,
            src_address=self.pg0.local_ip4,
            collector_port=4739,
            path_mtu=mtu,
            template_interval=interval,
            is_create=False,
        )

        exporters = list(self.vapi.vpp.details_iter(self.vapi.ipfix_all_exporter_get))
        self.assertTrue(len(exporters) == 2)
        exp = self.find_exp_by_collector_addr(exporters, self.pg1.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg1.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )
        exp = self.find_exp_by_collector_addr(exporters, self.pg3.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg3.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )

        # Delete final exporter (exporter in slot 0 can not be deleted)
        self.vapi.ipfix_exporter_create_delete(
            collector_address=self.pg3.remote_ip4,
            src_address=self.pg0.local_ip4,
            collector_port=4739,
            path_mtu=mtu,
            template_interval=interval,
            is_create=False,
        )

        exporters = list(self.vapi.vpp.details_iter(self.vapi.ipfix_all_exporter_get))
        self.assertTrue(len(exporters) == 1)
        exp = self.find_exp_by_collector_addr(exporters, self.pg1.remote_ip4)
        self.verify_exporter_detail(
            exp, IPv4Address(self.pg1.remote_ip4), IPv4Address(self.pg0.local_ip4)
        )
