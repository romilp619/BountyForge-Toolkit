import unittest

from bountyforge.portswigger_academy import (
    academy_stats,
    load_academy,
    load_solution_patterns,
    recommend_from_text,
    search_labs,
    search_solution_patterns,
    solution_pattern_stats,
)


class PortSwiggerAcademyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.academy = load_academy()
        cls.patterns = load_solution_patterns()

    def test_bundled_dataset_has_expected_coverage(self):
        stats = academy_stats(self.academy)
        self.assertGreaterEqual(stats["categories"], 31)
        self.assertGreaterEqual(stats["labs"], 270)

    def test_search_finds_xss_labs(self):
        rows = search_labs(self.academy, "DOM XSS", limit=5)
        self.assertTrue(rows)
        self.assertTrue(any("XSS" in row["title"] or "DOM" in row["category"] for row in rows))

    def test_recommend_from_artifact_text(self):
        rows = recommend_from_text(self.academy, "/api/v1/users/123 Authorization: Bearer abc graphql query mutation")
        categories = {row["category_id"] for row in rows}
        self.assertIn("api-testing", categories)
        self.assertIn("graphql-api-vulnerabilities", categories)


    def test_solution_patterns_cover_all_labs(self):
        stats = solution_pattern_stats(self.patterns)
        self.assertGreaterEqual(stats["categories"], 31)
        self.assertGreaterEqual(stats["labs"], 270)
        self.assertEqual(stats["labs"], stats["solutions_read"])

    def test_solution_pattern_search_finds_blind_sql(self):
        rows = search_solution_patterns(self.patterns, "blind sql", limit=10)
        self.assertTrue(rows)
        self.assertTrue(any("blind" in " ".join(row.get("method_tags", [])) for row in rows))


if __name__ == "__main__":
    unittest.main()
