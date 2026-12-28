import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { generateSbom, lockfileReader, parsePdmLock, parsePylock, type Component } from "./index.js";

const ids = (components: Component[]) => components.map(item => `${item.name}@${item.version}`);
const find = (components: Component[], name: string) => components.find(item => item.name === name)!;
const A = "a".repeat(64);
const B = "b".repeat(64);
const PYPI = "https://files.pythonhosted.org/packages/x";

describe("pylock.toml", () => {
  // As uv writes it: inline tables on one line, a date, and `index` on each package.
  const uv = `lock-version = "1.0"
created-by = "uv"
requires-python = ">=3.12"

[[packages]]
name = "attrs"
version = "26.1.0"
index = "https://pypi.org/simple"
sdist = { url = "${PYPI}/attrs-26.1.0.tar.gz", upload-time = 2026-03-19T14:22:25Z, size = 952055, hashes = { sha256 = "${A}" } }
wheels = [{ url = "${PYPI}/attrs-26.1.0-py3-none-any.whl", size = 67548, hashes = { sha256 = "${B}" } }]

[[packages]]
name = "colorama"
version = "0.4.6"
marker = "sys_platform == 'win32'"
index = "https://pypi.org/simple"
wheels = [{ url = "${PYPI}/colorama-0.4.6-py2.py3-none-any.whl", hashes = { md5 = "x", sha256 = "${B}" } }]

[[packages]]
name = "internal-sdk"
version = "3.0.0"
index = "https://pypi.example.internal/simple"

[[packages]]
name = "demo"
directory = { path = ".", editable = true }
`;
  // As pip writes it: every file is a table of its own, and no \`index\`.
  const pip = `lock-version = "1.0"
created-by = "pip"

[[packages]]
name = "attrs"
version = "26.1.0"

[[packages.wheels]]
name = "attrs-26.1.0-py3-none-any.whl"
url = "${PYPI}/attrs-26.1.0-py3-none-any.whl"

[packages.wheels.hashes]
sha256 = "${A}"

[[packages]]
name = "internal-sdk"
version = "3.0.0"

[[packages.wheels]]
url = "https://pypi.example.internal/internal_sdk-3.0.0-py3-none-any.whl"

[[packages]]
name = "forked"
version = "0.9.0"

[packages.vcs]
type = "git"
url = "https://github.com/acme/forked"
commit-id = "036256f9a8d1dda44085a2b92fa58199446a8339"
`;
  it("reads the layout of uv and PDM: a hash only for a single-file package, and no entry without a version", () => {
    const parsed = parsePylock(uv);
    expect(ids(parsed)).toEqual(["attrs@26.1.0", "colorama@0.4.6", "internal-sdk@3.0.0"]);
    expect(parsed.map(item => item.hashes?.[0]?.content)).toEqual([undefined, B, undefined]);
    expect(parsed.map(item => item.local)).toEqual([undefined, undefined, "private-registry"]);
  });
  it("reads the layout of pip, and tells another index by where its files are", () => {
    const parsed = parsePylock(pip);
    expect(ids(parsed)).toEqual(["attrs@26.1.0", "internal-sdk@3.0.0", "forked@0.9.0"]);
    expect(find(parsed, "attrs").hashes).toEqual([{ alg: "SHA-256", content: A }]);
    expect(parsed.map(item => item.local)).toEqual([undefined, "private-registry", "workspace"]);
  });
  it("reports edges only when the file records them, by version when two are locked", () => {
    expect(parsePylock(uv).some(item => item.dependsOn)).toBe(false);
    const graph = `[[packages]]\nname = "app"\nversion = "1"\ndependencies = [{ name = "NumPy", version = "2.1.0" }, { name = "six" }, { name = "gone" }]\n[[packages]]\nname = "numpy"\nversion = "1.26.4"\n[[packages]]\nname = "numpy"\nversion = "2.1.0"\n[[packages.dependencies]]\nname = "numpy"\n[[packages.dependencies]]\nname = "six"\n[[packages]]\nname = "six"\nversion = "1.17.0"\n`;
    expect(parsePylock(graph).map(item => ids((item.dependsOn ?? []) as Component[]))).toEqual([["numpy@2.1.0", "six@1.17.0"], [], ["six@1.17.0"], []]);
  });
  it("does not take text in strings, comments or other tables for packages or hashes", () => {
    const odd = `[[packages]] # one\n'name' = 'a'\nversion = "1.0" # 2.0\nwheels = [\n  { name = "hashes = { sha256 = \\"${B}\\" }", hashes = { sha256 = "${A}" }, url = '${PYPI}/a.whl' }, # } ]\n]\nmarker = """\n[[packages]]\nname = "ghost"\nversion = "9"\n"""\n[packages.tool.pdm]\nversion = "8"\ndependencies = ["ghost"]\n[tool.other]\nname = "ghost"\n`;
    expect(parsePylock(odd)).toEqual([{ ecosystem: "pypi", name: "a", version: "1.0", hashes: [{ alg: "SHA-256", content: A }] }]);
    for (const source of ["", "[[package]]\nname = \"a\"\nversion = \"1\"\n", "{}", "[[packages]]\nname = 1\nversion = 2\n"]) expect(parsePylock(source)).toEqual([]);
  });
  it("is found as pylock.toml and pylock.<name>.toml, and nothing else", () => {
    expect(["pylock.toml", "pylock.dev.toml", "pylock..toml", "pylock.a.b.toml", "my-pylock.toml"].map(name => lockfileReader(name)?.label)).toEqual(["pylock.toml", "pylock.toml", undefined, undefined, undefined]);
    const dir = mkdtempSync(join(tmpdir(), "0-pylock-"));
    try {
      mkdirSync(join(dir, "service"));
      writeFileSync(join(dir, "service", "pylock.prod.toml"), pip);
      const { bom, lockfiles } = generateSbom(dir, { toolVersion: "0" });
      expect(lockfiles).toEqual([{ path: "service/pylock.prod.toml", label: "pylock.toml", components: 3 }]);
      expect(bom.components.map(item => item.purl)).toEqual(["pkg:pypi/attrs@26.1.0", "pkg:pypi/forked@0.9.0", "pkg:pypi/internal-sdk@3.0.0"]);
      expect(bom.dependencies).toBeUndefined();
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("pdm.lock", () => {
  const lock = `# This file is @generated by PDM.
[metadata]
groups = ["default", "dev"]
lock_version = "4.5.1"

[[metadata.targets]]
requires_python = ">=3.10"

[[package]]
name = "requests"
version = "2.34.2"
groups = ["default"]
dependencies = [
    "certifi>=2023.5.7",
    "typing-extensions>=4.5; python_version < \\"3.13\\"",
]
files = [
    {file = "requests-2.34.2-py3-none-any.whl", hash = "sha256:${A}"},
    {file = "requests-2.34.2.tar.gz", hash = "sha256:${B}"},
]

[[package]]
name = "requests"
version = "2.34.2"
extras = ["socks"]
dependencies = [
    "PySocks!=1.5.7,>=1.5.6; extra == \\"socks\\"",
    "requests==2.34.2",
]

[[package]]
name = "pysocks"
version = "1.7.1"
files = [
    {file = "PySocks-1.7.1-py3-none-any.whl", hash = "sha256:${B}"},
]

[[package]]
name = "certifi"
version = "2026.11.20"

[[package]]
name = "forked"
version = "0.9.0"
git = "https://github.com/acme/forked.git"
revision = "036256f9a8d1dda44085a2b92fa58199446a8339"
`;
  it("merges the table PDM writes for a package's extras, and resolves requirement strings", () => {
    const parsed = parsePdmLock(lock);
    expect(ids(parsed)).toEqual(["requests@2.34.2", "pysocks@1.7.1", "certifi@2026.11.20", "forked@0.9.0"]);
    expect(find(parsed, "requests").dependsOn).toEqual([{ name: "certifi", version: "2026.11.20" }, { name: "pysocks", version: "1.7.1" }]);
  });
  it("gives a hash only for a single-file package, and marks one that is not from an index", () => {
    const parsed = parsePdmLock(lock);
    expect(parsed.map(item => item.hashes?.[0]?.content)).toEqual([undefined, B, undefined, undefined]);
    expect(parsed.map(item => item.local)).toEqual([undefined, undefined, undefined, "workspace"]);
    expect(parsePdmLock("not a lockfile")).toEqual([]);
  });
});

it("stays linear with many versions of one package", () => {
  const many = (table: string, dep: string) => Array.from({ length: 20_000 }, (_, index) => `[[${table}]]\nname = "a"\nversion = "${index}"\ndependencies = [\n    ${dep},\n]\n`).join("");
  const started = performance.now();
  expect(parsePylock(many("packages", '{ name = "a" }, { name = "a", version = "7" }'))).toHaveLength(20_000);
  expect(parsePdmLock(many("package", '"b>=1"'))).toHaveLength(20_000);
  expect(performance.now() - started).toBeLessThan(4000);
});
