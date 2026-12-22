"""Read-only lab app JNI smoke check. No radio or file command is issued."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys


def main(serial):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]+", serial) or serial.startswith("emulator-"):
        raise ValueError("physical serial required")
    adb = [str(Path(os.environ["ANDROID_HOME"], "platform-tools/adb.exe")), "-d", "-s", serial, "shell"]
    package = "com.fastshare.app.directlab"

    def read(*args):
        return subprocess.check_output(adb + list(args), timeout=10, text=True).strip()

    if read("getprop", "ro.serialno") != serial:
        raise RuntimeError("device changed")
    path = read("pm", "path", package).removeprefix("package:")
    if not re.fullmatch(r"/data/app/(?:~~[A-Za-z0-9._=-]+/)?com\.fastshare\.app\.directlab-[A-Za-z0-9._=-]+/base.apk", path):
        raise RuntimeError("unexpected lab package")
    lib = path.rsplit("/", 1)[0] + "/lib/arm64:" + path + "!/lib/arm64-v8a"
    command = f"CLASSPATH={path} app_process -Djava.library.path={lib} /system/bin com.fastshare.app.DirectNativeSmoke"
    result = read("run-as", package, "sh", "-c", shlex.quote(command))
    if result != "PASS: Android JNI temporary identities and command validation":
        raise RuntimeError("JNI smoke failed")
    print(result)


if __name__ == "__main__":
    main(sys.argv[1])