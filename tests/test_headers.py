"""H1 to H6: each rule with headers that fail it and headers that pass it."""

from __future__ import annotations

import unittest

from helpers import headers

from surface_audit.headers import (
    csp_policies,
    h1_hsts,
    h2_csp,
    h3_framing,
    h4_nosniff,
    h5_referrer,
    h6_permissions,
)
from surface_audit.rules import Verdict

HSTS = "Strict-Transport-Security"
CSP = "Content-Security-Policy"
FRAMES = "X-Frame-Options"


class TestH1Hsts(unittest.TestCase):
    def test_grades(self) -> None:
        cases = [
            ("includeSubDomains", "fail", "no readable max-age"),
            ("max-age=0", "fail", "max-age 0 is below 15552000"),
            ("max-age=15551999", "fail", "below 15552000"),
            ("max-age=15552000", "warn", "max-age 15552000 is below 31536000"),
            ('MAX-AGE="31536000"', "pass", "max-age 31536000"),
            ("max-age=63072000; preload", "pass", "max-age 63072000"),
            ("includeSubDomains ; max-age = 63072000", "pass", "max-age 63072000"),
            ("x-max-age=63072000", "fail", "no readable max-age"),
            ("max-age=63072000, max-age=0", "fail", "no readable max-age"),
            ("max-age=", "fail", "no readable max-age"),
            ("max-age=00000000000000000000", "fail", "max-age 0 is below 15552000"),
            ("max-age=" + "9" * 5000, "pass", "max-age 9999999999999999999"),
        ]
        for value, result, why in cases:
            with self.subTest(value=value):
                verdict = h1_hsts(headers((HSTS, value)))
                self.assertEqual(verdict.result, result)
                self.assertIn(why, verdict.detail)

    def test_missing_fails(self) -> None:
        verdict = h1_hsts(headers())
        self.assertEqual(verdict[:2], ("fail", "no strict-transport-security header"))
        self.assertIn("no HSTS header", verdict.detail)

    def test_the_answer_shows_the_value(self) -> None:
        verdict = h1_hsts(headers((HSTS, "max-age=63072000")))
        self.assertEqual(verdict.answer, "strict-transport-security: max-age=63072000")

    def test_a_header_that_repeats_a_directive_is_ignored_as_it_is_in_a_browser(self) -> None:
        for repeated, value in (
            ("max-age", "max-age=31536000; max-age=0"),
            ("max-age", "max-age=31536000; Max-Age=31536000"),
            ("includeSubDomains", "max-age=31536000; includeSubDomains; includesubdomains"),
        ):
            with self.subTest(value=value):
                verdict = h1_hsts(headers((HSTS, value)))
                why = f"browsers ignore an HSTS header that repeats {repeated}"
                self.assertEqual((verdict.result, verdict.detail), ("fail", why))

    def test_the_first_of_two_headers_decides_as_it_does_in_a_browser(self) -> None:
        off, on = (HSTS, "max-age=0"), (HSTS, "max-age=31536000")
        self.assertEqual(h1_hsts(headers(off, on)).result, "fail")
        self.assertEqual(h1_hsts(headers(on, off)).result, "pass")


class TestH2Csp(unittest.TestCase):
    def grade(self, *policies: str) -> Verdict:
        return h2_csp(headers(*((CSP, policy) for policy in policies)))

    def assert_weak(self, why: str, *policies: str) -> None:
        with self.subTest(policies=policies):
            verdict = self.grade(*policies)
            self.assertEqual((verdict.result, verdict.detail), ("warn", why))

    def assert_strict(self, *policies: str) -> None:
        with self.subTest(policies=policies):
            verdict = self.grade(*policies)
            why = "a policy is set and scripts are not opened up"
            self.assertEqual((verdict.result, verdict.detail), ("pass", why))

    def test_missing_fails(self) -> None:
        verdict = h2_csp(headers())
        self.assertEqual(verdict[:2], ("fail", "no content-security-policy header"))

    def test_report_only_is_not_a_policy(self) -> None:
        verdict = h2_csp(headers((f"{CSP}-Report-Only", "default-src 'self'")))
        self.assertEqual(verdict.result, "fail")
        self.assertIn("Report-Only", verdict.detail)

    def test_a_policy_that_limits_scripts_passes(self) -> None:
        self.assert_strict("default-src 'self'; script-src 'self'; object-src 'none'")
        self.assert_strict("script-src 'self' https://cdn.example.com")
        self.assert_strict("script-src 'self' blob:")

    def test_unsafe_script_sources_warn(self) -> None:
        self.assert_weak("the policy allows 'unsafe-inline'", "script-src 'self' 'unsafe-inline'")
        self.assert_weak("the policy allows 'unsafe-eval'", "script-src 'self' 'unsafe-eval'")
        self.assert_weak(
            "the policy allows 'unsafe-eval' and 'unsafe-inline'",
            "default-src 'self'; script-src 'UNSAFE-INLINE' 'unsafe-eval'",
        )

    def test_default_src_stands_in_for_script_src(self) -> None:
        self.assert_weak("the policy allows 'unsafe-inline'", "default-src 'self' 'unsafe-inline'")
        self.assert_weak("the policy allows default-src *", "default-src *")
        self.assert_strict("default-src 'self' 'unsafe-inline'; script-src 'self'")

    def test_default_src_open_to_all_warns_even_with_a_strict_script_src(self) -> None:
        self.assert_weak("the policy allows default-src *", "default-src *; script-src 'self'")

    def test_scripts_from_any_site_warn(self) -> None:
        for source in ("*", "https:", "http:", "data:", "https://*", "*:443"):
            why = f"the policy allows script-src {source}"
            self.assert_weak(why, f"default-src 'self'; script-src 'self' {source}")

    def test_strict_dynamic_makes_browsers_ignore_hosts_and_schemes(self) -> None:
        self.assert_strict("script-src 'nonce-abc' 'strict-dynamic' https: http:")
        self.assert_strict("script-src 'strict-dynamic' 'unsafe-inline'")

    def test_a_nonce_or_a_hash_makes_browsers_ignore_unsafe_inline(self) -> None:
        for source in ("'nonce-R4nd0m+/=='", "'sha256-qznLcsROx4GACP2dm0UCKCzCG+HiZ1guq6ZZDob='"):
            self.assert_strict(f"script-src 'self' 'unsafe-inline' {source}")
        for source in ("'nonce-'", "'nonce-{{ nonce }}'", "nonce-abc", "'sha1-abc'"):
            self.assert_weak(
                "the policy allows 'unsafe-inline'", f"script-src 'self' 'unsafe-inline' {source}"
            )

    def test_script_src_elem_stands_before_script_src_for_a_script_element(self) -> None:
        self.assert_weak(
            "the policy allows script-src-elem *", "script-src 'self'; script-src-elem *"
        )
        self.assert_weak(
            "the policy allows 'unsafe-inline'",
            "script-src 'self'; script-src-elem 'self' 'unsafe-inline'",
        )
        self.assert_strict("script-src 'self' https:; script-src-elem 'self'")

    def test_script_src_attr_stands_before_script_src_for_an_event_handler(self) -> None:
        self.assert_weak(
            "the policy allows 'unsafe-inline'",
            "script-src 'self'; script-src-attr 'unsafe-inline'",
        )
        self.assert_strict(
            "script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'"
        )

    def test_a_way_for_script_to_run_that_no_policy_limits_warns(self) -> None:
        missing = "no script-src or default-src, so"
        self.assert_weak(
            f"{missing} an injected event handler is not stopped", "script-src-elem 'self'"
        )
        self.assert_weak(
            f"{missing} eval is not stopped", "script-src-elem 'self'; script-src-attr 'none'"
        )
        self.assert_strict("script-src-elem 'self'; script-src-attr 'none'", "script-src 'self'")

    def test_a_policy_silent_on_scripts_warns(self) -> None:
        why = "no script-src or default-src, so injected script is not stopped"
        for policy in ("frame-ancestors 'none'", "img-src 'self'; style-src 'self'", "", " , "):
            self.assert_weak(why, policy)

    def test_unsafe_inline_for_styles_only_passes(self) -> None:
        self.assert_strict("default-src 'self'; style-src 'self' 'unsafe-inline'")

    def test_one_strict_policy_closes_what_another_leaves_open(self) -> None:
        self.assert_strict("script-src 'unsafe-inline' https:", "script-src 'self'")
        self.assert_strict("default-src *, default-src 'self'")
        self.assert_strict("frame-ancestors 'none'", "script-src 'self'")

    def test_a_hole_in_every_policy_is_a_hole(self) -> None:
        self.assert_weak(
            "the policy allows 'unsafe-inline'",
            "script-src 'unsafe-inline' 'unsafe-eval'",
            "script-src 'self' 'unsafe-inline'",
        )

    def test_the_first_of_a_repeated_directive_wins(self) -> None:
        self.assertEqual(
            csp_policies(headers((CSP, "Script-Src 'self'; script-src *; ;img-src"))),
            [{"script-src": ["'self'"], "img-src": []}],
        )


class TestH3Framing(unittest.TestCase):
    def test_grades(self) -> None:
        cases = [
            ((), "fail"),
            (((FRAMES, "ALLOW-FROM https://a.example.com"),), "fail"),
            (((FRAMES, "deny"),), "pass"),
            (((FRAMES, "SAMEORIGIN"),), "pass"),
            (((CSP, "default-src 'self'"),), "fail"),
            (((CSP, "default-src 'self'; frame-ancestors 'self'"),), "pass"),
        ]
        for sent, result in cases:
            with self.subTest(sent=sent):
                self.assertEqual(h3_framing(headers(*sent)).result, result)

    def test_a_repeated_frame_option_still_protects(self) -> None:
        same = (FRAMES, "SAMEORIGIN")
        self.assertEqual(
            h3_framing(headers(same, same)),
            ("pass", "x-frame-options: SAMEORIGIN, SAMEORIGIN", "X-Frame-Options SAMEORIGIN"),
        )
        both = h3_framing(headers(same, (FRAMES, "DENY")))
        self.assertEqual(
            (both.result, both.detail), ("pass", "X-Frame-Options DENY and SAMEORIGIN")
        )

    def test_a_frame_ancestors_that_lets_any_site_frame_fails(self) -> None:
        for sources in ("*", "https:", "http: 'self'", "https://*", "'self' *"):
            with self.subTest(sources=sources):
                policy = f"default-src 'self'; frame-ancestors {sources}"
                verdict = h3_framing(headers((CSP, policy), (FRAMES, "DENY")))
                self.assertEqual(verdict.result, "fail")
                self.assertIn("frame-ancestors", verdict.detail)

    def test_a_frame_ancestors_naming_who_may_frame_passes(self) -> None:
        for sources in ("'self'", "'self' https://app.example.com", "https://*.example.com"):
            with self.subTest(sources=sources):
                verdict = h3_framing(headers((CSP, f"frame-ancestors {sources}")))
                why = "frame-ancestors limits who may frame the page"
                self.assertEqual((verdict.result, verdict.detail), ("pass", why))

    def test_none_or_an_empty_list_blocks_all_framing(self) -> None:
        why = "'none' or an empty list blocks all framing"
        for policy in ("frame-ancestors 'none'", "frame-ancestors", "img-src *; frame-ancestors ;"):
            with self.subTest(policy=policy):
                verdict = h3_framing(headers((CSP, policy)))
                self.assertEqual((verdict.result, verdict.detail), ("pass", why))

    def test_one_policy_that_limits_framing_is_enough_in_either_order(self) -> None:
        opened, closed = (CSP, "frame-ancestors *"), (CSP, "frame-ancestors 'none'")
        for sent in ((opened, closed), (closed, opened)):
            with self.subTest(sent=sent):
                verdict = h3_framing(headers(*sent))
                self.assertEqual(
                    verdict[:2], ("pass", "content-security-policy: frame-ancestors 'none'")
                )
        self.assertEqual(h3_framing(headers(opened, opened)).result, "fail")

    def test_the_answer_names_what_decided_it(self) -> None:
        verdict = h3_framing(headers((CSP, "frame-ancestors")))
        self.assertEqual(verdict.answer, "content-security-policy: frame-ancestors")
        missing = "no x-frame-options header and no frame-ancestors"
        self.assertEqual(h3_framing(headers()).answer, missing)


class TestH4ToH6(unittest.TestCase):
    def test_nosniff(self) -> None:
        name = "X-Content-Type-Options"
        self.assertEqual(h4_nosniff(headers()).result, "fail")
        for value, result in (
            ("sniff", "fail"),
            (" NoSniff ", "pass"),
            ("nosniff, nosniff", "pass"),
            ("other, nosniff", "fail"),  # browsers read the first value only
        ):
            with self.subTest(value=value):
                self.assertEqual(h4_nosniff(headers((name, value))).result, result)
        self.assertEqual(h4_nosniff(headers((name, "nosniff"), (name, "nosniff"))).result, "pass")

    def test_referrer_and_permissions_policies_warn_when_missing(self) -> None:
        for rule, name in (
            (h5_referrer, "Referrer-Policy"),
            (h6_permissions, "Permissions-Policy"),
        ):
            with self.subTest(name=name):
                self.assertEqual(rule(headers()).result, "warn")
                self.assertEqual(rule(headers((name, "no-referrer"))).result, "pass")


if __name__ == "__main__":
    unittest.main()
