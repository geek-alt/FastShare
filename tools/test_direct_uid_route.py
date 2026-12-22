import unittest
from direct_uid_route import classify, INTERNET

PEER = "192.168.49.1"
DATA = "10708\n" + "\n".join(
    f"{ip} dev tun0 table 1051 src 10.2.0.2 uid 10708 \\    cache "
    for ip in (*INTERNET, PEER))


class RouteTests(unittest.TestCase):
    def test_same_tunnel(self):
        self.assertEqual(classify(DATA, PEER), "peer_uses_internet_tunnel")

    def test_different_is_unverified(self):
        route = DATA.replace(PEER+" dev tun0", PEER+" dev p2p0")
        self.assertEqual(classify(route, PEER), "different_interface_requires_live_verification")

    def test_split_sources(self):
        self.assertEqual(classify(DATA.replace("tun0", "wlan0", 1), PEER),
                         "internet_tunnel_unconfirmed")

    def test_ambiguous(self):
        for bad in (DATA+" \nextra", DATA.replace("uid 10708", "uid 2000", 1),
                    DATA.replace(PEER, "192.168.49.2"), DATA.replace(" dev ", " via 1.2.3.4 dev ")):
            with self.assertRaises(ValueError):
                classify(bad, PEER)


if __name__ == "__main__":
    unittest.main()