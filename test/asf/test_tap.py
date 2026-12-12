import unittest
import os

from asfframework import VppAsfTestCase, VppTestRunner
from config import config
from vpp_devices import VppTAPInterface


def tap_devices_accessible():
    """Both device nodes must exist and be opened read-write.

    tap_create_v2 opens /dev/net/tun, and the vhost backend used by the
    single-queue configuration opens /dev/vhost-net.
    """
    for device in ("/dev/net/tun", "/dev/vhost-net"):
        if not os.path.exists(device):
            return False
        if not os.access(device, os.R_OK) or not os.access(device, os.W_OK):
            return False
    return True


def buffer_pool_used(test):
    """Sum of the Used column over the default buffer pools."""
    output = test.vapi.cli("show buffers")
    used = []

    for line in output.splitlines():
        fields = line.split()
        if fields and fields[0].startswith("default-numa-"):
            used.append(int(fields[8]))

    test.assertTrue(used, "no default buffer pools found")
    return sum(used)


def tap_tx_desc_in_use(test, interface_name):
    """desc_in_use of the TX virtqueue, or None until it shows a value."""
    output = test.vapi.cli("show tap %s" % interface_name)
    in_tx = False

    for line in output.splitlines():
        if line.strip().startswith("Virtqueue (TX)"):
            in_tx = True
            continue
        if in_tx and "desc_in_use" in line:
            fields = line.replace(",", " ").split()
            return int(fields[fields.index("desc_in_use") + 1])

    return None


@unittest.skip("Requires root")
class TestTAP(VppAsfTestCase):
    """TAP Test Case"""

    def test_tap_add_del(self):
        """Create TAP interface"""
        tap0 = VppTAPInterface(self, tap_id=0)
        tap0.add_vpp_config()
        self.assertTrue(tap0.query_vpp_config())

    def test_tap_dump(self):
        """Test api dump w/ and w/o sw_if_index filtering"""
        MAX_INSTANCES = 10
        tap_instances = []
        for instance in range(MAX_INSTANCES):
            i = VppTAPInterface(self, tap_id=instance)
            i.add_vpp_config()
            tap_instances.append(i)
        details = self.vapi.sw_interface_tap_v2_dump()
        self.assertEqual(MAX_INSTANCES, len(details))
        details = self.vapi.sw_interface_tap_v2_dump(tap_instances[5].sw_if_index)
        self.assertEqual(1, len(details))


@unittest.skipIf("tap" in config.excluded_plugins, "Exclude TAP plugin tests")
@unittest.skipUnless(
    tap_devices_accessible(), "requires access to /dev/net/tun and /dev/vhost-net"
)
class TestTAPTXTeardown(VppAsfTestCase):
    """Buffers the backend holds are released when the TAP is deleted"""

    vpp_worker_count = 0

    def test_tap_tx_teardown_frees_outstanding_buffers(self):
        """Delete a TAP whose TX ring still holds published descriptors"""
        baseline = buffer_pool_used(self)
        reply = self.vapi.tap_create_v2(id=100)
        sw_if_index = reply.sw_if_index
        stream_name = "tap-teardown"
        stream_added = False

        try:
            interface = self.vapi.sw_interface_dump(sw_if_index=sw_if_index)
            self.assertTrue(interface, "TAP interface not found in dump")
            interface_name = interface[0].interface_name

            self.vapi.cli("set interface state %s up" % interface_name)

            try:
                self.vapi.cli(
                    "packet-generator new {\n"
                    "  name %s\n"
                    "  limit 64\n"
                    "  size 128-128\n"
                    "  interface local0\n"
                    "  tx-interface %s\n"
                    "  node %s-output\n"
                    "  data {\n"
                    "    IP4: 1.2.3 -> dead.0000.0001\n"
                    "    UDP: 11.22.33.44 -> 11.22.34.44\n"
                    "      ttl 2 checksum 13\n"
                    "    UDP: 1234 -> 2345\n"
                    "      checksum 11\n"
                    "    incrementing 114\n"
                    "  }\n"
                    "}" % (stream_name, interface_name, interface_name)
                )
                stream_added = True
                self.vapi.cli("packet-generator enable-stream %s" % stream_name)

                desc_in_use = 0
                for _ in range(50):
                    desc_in_use = tap_tx_desc_in_use(self, interface_name)
                    if desc_in_use:
                        break
                    self.sleep(0.1)

                self.assertTrue(
                    desc_in_use,
                    "no descriptor stayed in use on the TX ring, so teardown "
                    "never has to release a published buffer",
                )
            finally:
                if stream_added:
                    self.vapi.cli("packet-generator delete %s" % stream_name)
        finally:
            self.vapi.tap_delete_v2(sw_if_index=sw_if_index)

        for _ in range(50):
            used = buffer_pool_used(self)
            if used <= baseline:
                break
            self.sleep(0.1)

        self.assertLessEqual(
            used,
            baseline,
            "TAP teardown leaked %d buffers (%d used, baseline %d)"
            % (used - baseline, used, baseline),
        )


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
