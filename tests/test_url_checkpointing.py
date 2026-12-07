import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bountyforge import cli


class StreamingCheckpointTests(unittest.TestCase):
    def test_streaming_output_is_saved_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkpoint = Path(tmp) / "urls.txt"
            checkpoint.write_text("https://old.test/\n", encoding="utf-8")
            lines = cli._run_pipe(
                "printf 'https://new.test/\\nhttps://old.test/\\nhttps://new2.test/\\n'",
                show_live=True,
                checkpoint_file=checkpoint,
                label="test",
            )
            self.assertEqual(
                ["https://old.test/", "https://new.test/", "https://new2.test/"],
                lines,
            )
            self.assertEqual(lines, cli._read_lines(checkpoint))

    def test_keyboard_interrupt_keeps_lines_already_received(self):
        class InterruptingOutput:
            def __init__(self):
                self.sent = False

            def __iter__(self):
                return self

            def __next__(self):
                if not self.sent:
                    self.sent = True
                    return "https://saved-before-interrupt.test/\n"
                raise KeyboardInterrupt

        class FakeProcess:
            pid = 12345
            stdout = InterruptingOutput()

            def poll(self):
                return None

        with tempfile.TemporaryDirectory() as tmp:
            checkpoint = Path(tmp) / "partial.txt"
            with (
                patch.object(cli.subprocess, "Popen", return_value=FakeProcess()),
                patch.object(cli, "_stop_process_group") as stop,
                self.assertRaises(KeyboardInterrupt),
            ):
                cli._run_pipe(
                    "unused",
                    show_live=True,
                    checkpoint_file=checkpoint,
                    label="interrupt-test",
                )
            stop.assert_called_once()
            self.assertEqual(
                ["https://saved-before-interrupt.test/"],
                cli._read_lines(checkpoint),
            )


class UrlStageTests(unittest.TestCase):
    def test_wayback_parallel_command_streams_real_fake_tool_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = root / "live_urls.txt"
            live.write_text("https://one.test/\nhttps://two.test/\n", encoding="utf-8")
            fake_tool = root / "waybackurls"
            fake_tool.write_text(
                "#!/bin/sh\nwhile IFS= read -r url; do printf '%sarchive\\n' \"$url\"; done\n",
                encoding="utf-8",
            )
            fake_tool.chmod(0o755)
            ctx = {
                "output_dir": tmp,
                "available": {"waybackurls": str(fake_tool)},
                "live_urls_file": str(live),
            }
            with (
                patch.object(cli, "_ask_yn", return_value=True),
                patch.object(cli, "_ask_int", return_value=2),
            ):
                cli.step_waybackurls(ctx)
            self.assertEqual(
                {"https://one.test/archive", "https://two.test/archive"},
                set(cli._read_lines(root / "wayback_urls.txt")),
            )

    def test_wayback_exposes_parallel_workers_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            live = Path(tmp) / "live_urls.txt"
            live.write_text("https://one.test/\nhttps://two.test/\n", encoding="utf-8")
            ctx = {
                "output_dir": tmp,
                "available": {"waybackurls": "/tools/waybackurls"},
                "live_urls_file": str(live),
            }
            with (
                patch.object(cli, "_ask_yn", return_value=True),
                patch.object(cli, "_ask_int", return_value=7),
                patch.object(cli, "_run_pipe", return_value=["https://one.test/a"]) as run,
            ):
                cli.step_waybackurls(ctx)
            command = run.call_args.args[0]
            self.assertIn("xargs -r -P 7", command)
            self.assertEqual(str(Path(tmp) / "wayback_urls.txt"), run.call_args.kwargs["checkpoint_file"])

    def test_gau_uses_internal_threads_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            live = Path(tmp) / "live_urls.txt"
            live.write_text("https://one.test/\n", encoding="utf-8")
            ctx = {
                "output_dir": tmp,
                "available": {"gau": "/tools/gau"},
                "live_urls_file": str(live),
            }
            with (
                patch.object(cli, "_ask_yn", return_value=True),
                patch.object(cli, "_ask_int", return_value=13),
                patch.object(cli, "_run_pipe", return_value=["https://one.test/a"]) as run,
            ):
                cli.step_gau(ctx)
            command = run.call_args.args[0]
            self.assertIn("--threads 13", command)
            self.assertNotIn("while read", command)
            self.assertEqual(str(Path(tmp) / "gau_urls.txt"), run.call_args.kwargs["checkpoint_file"])


if __name__ == "__main__":
    unittest.main()
