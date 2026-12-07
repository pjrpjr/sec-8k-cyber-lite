"""Deterministic US SEC EDGAR federal holiday & 4-business-day calendar tests."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import unittest

from adapters.sec_cyber_8k_seal import (
    add_sec_business_days,
    is_us_sec_federal_holiday,
    us_sec_federal_holidays,
)


class TestSec8kFederalHolidayCalendar(unittest.TestCase):
    def test_federal_holidays_exact_sets_2025_to_2028(self) -> None:
        expected = {
            2025: frozenset(
                {
                    date(2025, 1, 1),    # Wed New Year's Day
                    date(2025, 1, 20),   # Mon MLK Jr. Day
                    date(2025, 2, 17),   # Mon Washington's Birthday
                    date(2025, 5, 26),   # Mon Memorial Day
                    date(2025, 6, 19),   # Thu Juneteenth
                    date(2025, 7, 4),    # Fri Independence Day
                    date(2025, 9, 1),    # Mon Labor Day
                    date(2025, 10, 13),  # Mon Columbus Day
                    date(2025, 11, 11),  # Tue Veterans Day
                    date(2025, 11, 27),  # Thu Thanksgiving
                    date(2025, 12, 25),  # Thu Christmas Day
                }
            ),
            2026: frozenset(
                {
                    date(2026, 1, 1),    # Thu New Year's Day
                    date(2026, 1, 19),   # Mon MLK Jr. Day
                    date(2026, 2, 16),   # Mon Washington's Birthday
                    date(2026, 5, 25),   # Mon Memorial Day
                    date(2026, 6, 19),   # Fri Juneteenth
                    date(2026, 7, 3),    # Fri Independence Day (observed for Sat Jul 4)
                    date(2026, 9, 7),    # Mon Labor Day
                    date(2026, 10, 12),  # Mon Columbus Day
                    date(2026, 11, 11),  # Wed Veterans Day
                    date(2026, 11, 26),  # Thu Thanksgiving
                    date(2026, 12, 25),  # Fri Christmas Day
                }
            ),
            2027: frozenset(
                {
                    date(2027, 1, 1),    # Fri New Year's Day
                    date(2027, 1, 18),   # Mon MLK Jr. Day
                    date(2027, 2, 15),   # Mon Washington's Birthday
                    date(2027, 5, 31),   # Mon Memorial Day
                    date(2027, 6, 18),   # Fri Juneteenth (observed for Sat Jun 19)
                    date(2027, 7, 5),    # Mon Independence Day (observed for Sun Jul 4)
                    date(2027, 9, 6),    # Mon Labor Day
                    date(2027, 10, 11),  # Mon Columbus Day
                    date(2027, 11, 11),  # Thu Veterans Day
                    date(2027, 11, 25),  # Thu Thanksgiving
                    date(2027, 12, 24),  # Fri Christmas Day (observed for Sat Dec 25)
                    date(2027, 12, 31),  # Fri New Year's Day 2028 (observed for Sat Jan 1 2028)
                }
            ),
            2028: frozenset(
                {
                    date(2028, 1, 17),   # Mon MLK Jr. Day (Jan 1 2028 observed on 2027-12-31)
                    date(2028, 2, 21),   # Mon Washington's Birthday
                    date(2028, 5, 29),   # Mon Memorial Day
                    date(2028, 6, 19),   # Mon Juneteenth
                    date(2028, 7, 4),    # Tue Independence Day
                    date(2028, 9, 4),    # Mon Labor Day
                    date(2028, 10, 9),   # Mon Columbus Day
                    date(2028, 11, 10),  # Fri Veterans Day (observed for Sat Nov 11)
                    date(2028, 11, 23),  # Thu Thanksgiving
                    date(2028, 12, 25),  # Mon Christmas Day
                }
            ),
        }
        for year, expected_set in expected.items():
            with self.subTest(year=year):
                actual = us_sec_federal_holidays(year)
                self.assertEqual(actual, expected_set)
                for h in expected_set:
                    self.assertTrue(is_us_sec_federal_holiday(h))

    def test_year_boundary_observed_new_years_2021_2022_2023(self) -> None:
        self.assertTrue(is_us_sec_federal_holiday(date(2021, 12, 31)))
        self.assertFalse(is_us_sec_federal_holiday(date(2022, 1, 1)))
        self.assertEqual(len(us_sec_federal_holidays(2022)), 10)
        self.assertFalse(is_us_sec_federal_holiday(date(2023, 1, 1)))
        self.assertTrue(is_us_sec_federal_holiday(date(2023, 1, 2)))

    def test_juneteenth_historical_cutoff(self) -> None:
        self.assertFalse(is_us_sec_federal_holiday(date(2020, 6, 19)))
        self.assertTrue(is_us_sec_federal_holiday(date(2021, 6, 18)))
        self.assertFalse(is_us_sec_federal_holiday(date(2021, 6, 19)))

    def test_non_federal_market_or_civic_days_not_holidays(self) -> None:
        non_holidays = (
            date(2026, 4, 3),    # Good Friday (market closed, SEC EDGAR open / non-federal holiday)
            date(2026, 11, 3),   # Election Day
            date(2026, 11, 27),  # Day after Thanksgiving
            date(2026, 12, 24),  # Thursday Christmas Eve
        )
        for day in non_holidays:
            with self.subTest(day=day.isoformat()):
                self.assertFalse(is_us_sec_federal_holiday(day))

    def test_four_business_day_deadlines_across_holidays_and_weekends(self) -> None:
        cases = [
            ("mon_to_fri_no_holiday", date(2026, 3, 2), date(2026, 3, 6)),
            ("tue_to_mon_weekend", date(2026, 3, 3), date(2026, 3, 9)),
            ("sat_start", date(2026, 3, 7), date(2026, 3, 12)),
            ("sun_start", date(2026, 3, 8), date(2026, 3, 12)),
            ("holiday_start_thanksgiving", date(2026, 11, 26), date(2026, 12, 2)),
            ("spans_thanksgiving_2026", date(2026, 11, 24), date(2026, 12, 1)),
            ("spans_observed_sat_july4_2026", date(2026, 7, 1), date(2026, 7, 8)),
            ("spans_observed_sun_july4_2027", date(2027, 7, 1), date(2027, 7, 8)),
            ("spans_observed_christmas_2027", date(2027, 12, 23), date(2027, 12, 30)),
            ("spans_observed_new_years_2028_on_dec31_2027", date(2027, 12, 27), date(2028, 1, 3)),
            ("spans_observed_sun_new_years_2023", date(2022, 12, 29), date(2023, 1, 5)),
            ("spans_leap_day_2028", date(2028, 2, 25), date(2028, 3, 2)),
        ]
        for label, start, expected_deadline in cases:
            with self.subTest(label=label):
                self.assertEqual(add_sec_business_days(start, 4), expected_deadline)

    def test_add_business_days_edge_inputs(self) -> None:
        self.assertEqual(add_sec_business_days(date(2026, 11, 24), 0), date(2026, 11, 24))
        dt_start = datetime(2026, 11, 24, 17, 30, tzinfo=timezone.utc)
        res = add_sec_business_days(dt_start, 4)
        self.assertEqual(type(res), date)
        self.assertEqual(res, date(2026, 12, 1))
        self.assertTrue(is_us_sec_federal_holiday(datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)))

        for bad_days in (-1, -4, True, False, "4"):
            with self.subTest(bad_days=bad_days):
                with self.assertRaises(ValueError):
                    add_sec_business_days(date(2026, 11, 24), bad_days)  # type: ignore[arg-type]

    def test_four_year_calendar_invariant(self) -> None:
        cur = date(2025, 1, 1)
        end = date(2028, 12, 31)
        checked = 0
        while cur <= end:
            deadline = add_sec_business_days(cur, 4)
            self.assertLess(deadline.weekday(), 5)
            self.assertFalse(is_us_sec_federal_holiday(deadline))

            bd_count = 0
            probe = cur + timedelta(days=1)
            while probe <= deadline:
                if probe.weekday() < 5 and not is_us_sec_federal_holiday(probe):
                    bd_count += 1
                probe += timedelta(days=1)
            self.assertEqual(bd_count, 4, msg=f"Invariant failed for {cur.isoformat()}")

            checked += 1
            cur += timedelta(days=1)
        self.assertEqual(checked, 1461)


if __name__ == "__main__":
    unittest.main()
