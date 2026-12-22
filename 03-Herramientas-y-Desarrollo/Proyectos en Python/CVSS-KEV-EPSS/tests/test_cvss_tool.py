
import unittest

from cvss_tool import (
    validate_cve,
    calculate_cvss,
    prioritize
)


class TestCVSSTool(unittest.TestCase):

    def test_valid_cve(self):
        self.assertEqual(
            validate_cve("cve-2021-44228"),
            "CVE-2021-44228"
        )

    def test_invalid_cve(self):
        with self.assertRaises(ValueError):
            validate_cve("CVE-123")

    def test_cvss31(self):
        vector = (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
            "S:U/C:H/I:H/A:H"
        )
        version, score, severity = calculate_cvss(vector)

        self.assertEqual(version, "3.x")
        self.assertEqual(score, 9.8)
        self.assertEqual(severity, "Critical")

    def test_cvss40(self):
        vector = (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/"
            "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        )
        version, score, severity = calculate_cvss(vector)

        self.assertEqual(version, "4.0")
        self.assertEqual(score, 9.3)
        self.assertEqual(severity, "Critical")

    def test_kev_priority(self):
        self.assertEqual(
            prioritize("Critical", True, 0.99, "alta"),
            "P0"
        )

    def test_critical_priority(self):
        self.assertEqual(
            prioritize("Critical", False, 0.10, "media"),
            "P1"
        )

    def test_epss_priority(self):
        self.assertEqual(
            prioritize("Low", False, 0.60, "media"),
            "P3"
        )

    def test_high_asset_criticality(self):
        self.assertEqual(
            prioritize("High", False, 0.10, "alta"),
            "P1"
        )


if __name__ == "__main__":
    unittest.main()
