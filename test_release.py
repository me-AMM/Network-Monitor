"""python test_release.py  - every file that carries the version number must name the same version."""
import os, re, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def find(name, pattern):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return re.findall(pattern, f.read())


class Version(unittest.TestCase):
    def setUp(self):
        self.version = find("installer.iss", r'#define AppVersion "([^"]+)"')[0]

    def test_the_exe_has_the_version_of_the_setup(self):
        self.assertEqual(find("version_info.txt", r"'(?:File|Product)Version', '([^']+)'"), [self.version] * 2)
        numbers = ", ".join(self.version.split(".") + ["0"])
        self.assertEqual(find("version_info.txt", r"(?:filevers|prodvers)=\(([^)]+)\)"), [numbers] * 2)

    def test_the_changelog_starts_with_it(self):
        self.assertEqual(find("CHANGELOG.txt", r"\ANETWORK MONITOR (\S+)"), [self.version])


class Packing(unittest.TestCase):
    """PyInstaller warns against administrator rights for a one-file exe: it unpacks its libraries to a temporary
    folder at every start, and someone could swap them there. As a folder they stay in the protected program folder."""
    def test_the_program_is_built_as_a_folder(self):
        build = find("build.bat", r"(?m)^%PY% -m PyInstaller .*$")
        self.assertEqual(len(build), 1)
        self.assertIn("--onedir", build[0])
        self.assertNotIn("--onefile", build[0])

    def test_the_setup_installs_the_whole_folder_and_removes_the_old_libraries(self):
        self.assertEqual(find("installer.iss", r'(?m)^Source: "dist\\NetworkMonitor\\\*"; DestDir: "\{app\}"; Flags: (.*)$'),
                         ["ignoreversion recursesubdirs createallsubdirs"])
        self.assertEqual(find("installer.iss", r'(?m)^Type: filesandordirs; Name: "(.*)"$'), [r"{app}\_internal"])

    def test_the_build_check_refuses_libraries_outside_the_program_folder(self):
        import app
        app.files_stay_in_place(r"C:\Program Files\Network Monitor\_internal", r"C:\Program Files\Network Monitor")
        for bundle in (r"C:\Windows\Temp\_MEI12", r"C:\Program Files\Network Monitor 2\_internal"):
            with self.assertRaises(RuntimeError):
                app.files_stay_in_place(bundle, r"C:\Program Files\Network Monitor")


if __name__ == "__main__":
    unittest.main()
