import pytest

from app.normalization.normalize import NormalizationError, normalize_web_access


def _line(ts: str) -> str:
    return f'web01 198.51.100.100 - - [{ts}] "GET /a HTTP/1.1" 200 5 "-" "ua" rt=0.001'


def test_default_and_iso8601_access_log_timestamps_mean_the_same_instant():
    a = normalize_web_access(_line("10/Dec/2026:07:00:08 +0700"))[0].timestamp
    b = normalize_web_access(_line("2026-12-10T00:00:08+00:00"))[0].timestamp
    assert a == b


@pytest.mark.parametrize("ts", ["2026-12-10T00:00:08", "yesterday"])
def test_bad_access_log_timestamps_are_rejected(ts):
    with pytest.raises(NormalizationError):
        normalize_web_access(_line(ts))
