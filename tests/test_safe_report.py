import unittest
from utils.safe_report import render_report


class SafeReportTests(unittest.TestCase):
    def test_markup_is_data(self):
        raw = '# Title\n<script>example</script>\n<img src=x onerror=example>\n& "'
        html = render_report(raw)
        self.assertIn("<h1>Title</h1>", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img ", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&amp; &quot;", html)

    def test_policy_and_format(self):
        result = render_report("## Heading\n**bold**\n`code`")
        self.assertIn("default-src 'none'", result)
        self.assertIn("<h2>Heading</h2>", result)
        self.assertIn("<strong>bold</strong>", result)
        self.assertIn("<code>code</code>", result)


if __name__ == "__main__":
    unittest.main()
