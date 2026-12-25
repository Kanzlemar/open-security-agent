import unittest
from open_security_agent import remediation

class TestRemediation(unittest.TestCase):
    def test_delivery_markers(self):
        # Test known markers
        self.assertTrue(remediation.DELIVERY_MARKERS[0][1](".github/workflows/main.yml"))
        self.assertTrue(remediation.DELIVERY_MARKERS[2][1]("Dockerfile"))
        self.assertTrue(remediation.DELIVERY_MARKERS[5][1]("main.tf"))
        # Test unknown marker
        self.assertFalse(remediation.DELIVERY_MARKERS[0][1]("random.txt"))

    def test_text_structure(self):
        # Verify non-empty guidance fields
        self.assertIn("en", remediation.TEXT)
        self.assertTrue(len(remediation.TEXT["en"]["steps_list"]) > 0)
        self.assertIsInstance(remediation.TEXT["en"]["steps_list"], list)
        self.assertGreater(len(remediation.TEXT["en"]["approval_text"]), 10)

if __name__ == "__main__":
    unittest.main()
