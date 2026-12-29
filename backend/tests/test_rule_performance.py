import time

from app.detection.windows import _defender_command


def test_defender_rule_stays_fast_on_long_hostile_command_lines():
    seeds = ["reg add Windows Defender ", "Set-MpPreference -", "sc stop ", "reg add Windows Defender Disable ", "MpCmdRun "]
    started = time.perf_counter()
    for seed in seeds:
        assert _defender_command(seed * (16384 // len(seed))) is False
    assert time.perf_counter() - started < 1.0
