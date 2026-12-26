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


if __name__ == "__main__":
    unittest.main()
