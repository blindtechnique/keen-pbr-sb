"""Exercise the BusyBox-compatible sampler with artificial /proc counters."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "measure-keenetic-runtime.sh"


class RuntimeSample(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.pid = self.root / "42"
        self.pid.mkdir()
        self.env = dict(os.environ, KPBR_PERF_PROC_ROOT=str(self.root))

    def publish(self, after=False, start=900, io=True):
        self.root.joinpath("stat").write_text(
            "cpu  100 0 0 %d 0 0 0 0 5 5\n" % (500 if after else 100)
        )
        fields = ["S"] + ["0"] * 19
        fields[11:13] = ["25" if after else "10", "5" if after else "0"]
        fields[19] = str(start)
        self.pid.joinpath("stat").write_text("42 (keen-pbr) " + " ".join(fields) + "\n")
        self.pid.joinpath("status").write_text(
            "Name:\tkeen-pbr\nVmRSS:\t%d kB\nVmHWM:\t4096 kB\n" % (2500 if after else 2000)
        )
        if io:
            self.pid.joinpath("io").write_text(
                "read_bytes: %d\nwrite_bytes: %d\n" % ((105, 26) if after else (5, 6))
            )

    def measure(self, start=900, io=True):
        self.publish(io=io)
        # Replace the delay only for this test: synchronize on completion of
        # the first sample, even on a heavily loaded builder.
        harness = 'sleep() { echo sampled; read -r advance; }\n. "$0"'
        with subprocess.Popen(
            ["sh", "-c", harness, str(SCRIPT), "1", "42"], env=self.env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        ) as process:
            self.assertEqual(process.stdout.readline(), "sampled\n")
            self.publish(after=True, start=start, io=io)
            output, error = process.communicate("next\n", timeout=5)
            return process.returncode, output, error

    def test_cpu_memory_and_io(self):
        code, output, error = self.measure()
        self.assertEqual(code, 0, error)
        self.assertIn("cpu_machine_pct=5.00 rss_start_kib=2000 rss_end_kib=2500", output)
        self.assertIn("hwm_kib=4096 read_bytes=100 write_bytes=20", output)

    def test_kernel_without_process_io(self):
        code, output, error = self.measure(io=False)
        self.assertEqual(code, 0, error)
        self.assertIn("read_bytes=NA write_bytes=NA", output)

    def test_reused_pid_does_not_produce_a_sample(self):
        code, output, _ = self.measure(start=901)
        self.assertNotEqual(code, 0)
        self.assertEqual(output, "")

    def test_refuses_wrong_process(self):
        self.publish()
        self.pid.joinpath("status").write_text("Name:\tother\nVmRSS:\t2000 kB\n")
        result = subprocess.run(["sh", str(SCRIPT), "1", "42"], env=self.env, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
