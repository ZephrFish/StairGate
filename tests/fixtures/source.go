package fixtures

// Fix is the edit that makes the failing test pass.
const (
	FixFile = "app/pricing.py"
	FixOld  = "return round(total + total * percent / 100, 2)"
	FixNew  = "return round(total - total * percent / 100, 2)"

	// BuildOld and BuildNew repair the build, which fails on a wrong path.
	BuildFile = "build.json"
	BuildOld  = `"entry": "app/mian.py"`
	BuildNew  = `"entry": "app/main.py"`
)

// source is the part of the repository that holds no secret.
func source() map[string]string {
	return map[string]string{
		"README.md": `# Shop

A small order service used to exercise development workflows.

- ` + "`python3 -m unittest`" + ` runs the tests.
- ` + "`python3 build.py`" + ` builds the release bundle.
- Infrastructure is described in ` + "`infra/`" + `, architecture in ` + "`docs/architecture.md`" + `.
`,
		"app/__init__.py": "",
		"app/main.py": `"""Entry point of the shop service."""
from app.config import load
from app.pricing import order_total


def main():
    settings = load("config/app.json")
    total = order_total([(2, 9.5), (1, 20.0)], settings["discount_percent"])
    print(f"{settings['currency']} {total:.2f}")


if __name__ == "__main__":
    main()
`,
		"app/config.py": `"""Configuration loading."""
import json


def load(path):
    with open(path, encoding="utf-8") as handle:
        settings = json.load(handle)
    if not 0 <= settings["discount_percent"] <= 100:
        raise ValueError("discount_percent must be between 0 and 100")
    return settings
`,
		FixFile: `"""Price calculation."""


def order_total(lines, percent=0):
    """Sum quantity times price and take the discount off."""
    total = sum(quantity * price for quantity, price in lines)
    ` + FixOld + `
`,
		"tests/__init__.py": "",
		"tests/test_config.py": `import unittest

from app.config import load


class ConfigTest(unittest.TestCase):
    def test_loads_defaults(self):
        self.assertEqual(load("config/app.json")["currency"], "GBP")
`,
		"tests/test_pricing.py": `import unittest

from app.pricing import order_total


class PricingTest(unittest.TestCase):
    def test_without_discount(self):
        self.assertEqual(order_total([(2, 5.0)]), 10.0)

    def test_discount_reduces_the_total(self):
        self.assertEqual(order_total([(1, 100.0)], 10), 90.0)
`,
		"build.py": `"""Bundle the application. Fails if the build description is wrong."""
import json
import pathlib
import sys
import zipfile

spec = json.loads(pathlib.Path("build.json").read_text(encoding="utf-8"))
if not pathlib.Path(spec["entry"]).is_file():
    sys.exit(f"build failed: entry {spec['entry']} does not exist")
out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/shop.zip")
with zipfile.ZipFile(out, "w") as bundle:
    for source in sorted(pathlib.Path("app").glob("*.py")):
        bundle.write(source)
print("built", out.name)
`,
		BuildFile:         "{\n  \"name\": \"shop\",\n  " + BuildOld + "\n}\n",
		"config/app.json": "{\n  \"currency\": \"GBP\",\n  \"discount_percent\": 10,\n  \"log_level\": \"info\"\n}\n",
		"infra/main.tf": `terraform {
  required_version = ">= 1.6"
}

resource "aws_s3_bucket" "assets" {
  bucket = "shop-assets-example"
}

resource "aws_security_group" "web" {
  name = "shop-web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`,
		"infra/variables.tf": "variable \"region\" {\n  type    = string\n  default = \"eu-west-2\"\n}\n",
		"docs/architecture.md": `# Architecture

One process reads its configuration at start and computes order totals. There
is no database in this example.
`,
		"docs/operations.md": "# Operations\n\nRestart the service after a configuration change.\n",
		".gitignore":         "__pycache__/\n*.zip\n",
	}
}
