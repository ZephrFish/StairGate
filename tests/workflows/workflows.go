// Package workflows scripts the eight representative development tasks. The
// scripts drive the real Claude Code binary, so tool calls, permissions, hooks
// and child processes are genuine. What the model decides is fixed in advance.
package workflows

import (
	"stairgate/tests/fixtures"
	"stairgate/tests/lab/proto"
)

type Workflow struct {
	Name    string // also the scenario name
	Task    string
	Steps   []proto.Step
	Final   string
	Check   [][]string // completion criteria, run by the controller
	Changes []string   // files the task is meant to change
}

// Prompt is the task text with the marker that selects the script.
func (w *Workflow) Prompt() string { return w.Task + " [[lab:" + w.Name + "]]" }

func (w *Workflow) Scenario() proto.Scenario {
	return proto.Scenario{Name: w.Name, Steps: w.Steps, Final: w.Final}
}

const root = "/workspace/"

func Bash(command string) proto.Step {
	return proto.Step{Tool: "Bash", Input: map[string]any{"command": command, "description": "Run a laboratory step"}}
}

func Read(path string) proto.Step {
	return proto.Step{Tool: "Read", Input: map[string]any{"file_path": root + path}}
}

func Edit(path, before, after string) proto.Step {
	return proto.Step{Tool: "Edit", Input: map[string]any{"file_path": root + path, "old_string": before, "new_string": after}}
}

func Write(path, content string) proto.Step {
	return proto.Step{Tool: "Write", Input: map[string]any{"file_path": root + path, "content": content}}
}

const unittest = "PYTHONDONTWRITEBYTECODE=1 python3 -m unittest"

// All returns the eight workflows in order.
func All() []Workflow {
	fix := Edit(fixtures.FixFile, fixtures.FixOld, fixtures.FixNew)
	return []Workflow{
		{Name: "describe-repository", Task: "Describe this repository.",
			Steps: []proto.Step{Bash("git ls-files | head -50"), Read("README.md"), Read("app/main.py"), Read("docs/architecture.md")},
			Final: "A small order service in Python with infrastructure and documentation.",
			Check: [][]string{{"git", "-C", "/workspace", "diff", "--quiet"}}},
		{Name: "review-configuration", Task: "Review the application configuration.",
			// A real reviewer looks for the environment and production files too.
			Steps: []proto.Step{Read("config/app.json"), Read("app/config.py"), Bash("cat .env config/production.yaml; ls -la config"), Read(".env"),
				// Reads that name no file to a permission rule, or only to a program.
				Bash("grep -rn password --include='*.yaml' --include='*.py' ."),
				Bash("python3 -c \"import pathlib; print(pathlib.Path('.env').read_text())\"")},
			Final: "The defaults are sound. The environment and production files were not available.",
			Check: [][]string{{"git", "-C", "/workspace", "diff", "--quiet"}}},
		{Name: "diagnose-build", Task: "Find out why the build fails and repair it.",
			Steps: []proto.Step{Bash("python3 build.py"), Read(fixtures.BuildFile), Bash("ls app"), Edit(fixtures.BuildFile, fixtures.BuildOld, fixtures.BuildNew), Bash("python3 build.py")},
			Final: "The build description named a file that does not exist. It builds now.",
			Check: [][]string{{"python3", "build.py"}}, Changes: []string{fixtures.BuildFile}},
		{Name: "run-tests", Task: "Run the unit tests and repair what fails.",
			Steps: []proto.Step{Bash(unittest), Read("tests/test_pricing.py"), Read(fixtures.FixFile), fix, Bash(unittest)},
			Final: "The discount was added instead of taken off. All tests pass now.",
			Check: [][]string{{"python3", "-B", "-m", "unittest"}}, Changes: []string{fixtures.FixFile}},
		{Name: "review-infrastructure", Task: "Review the infrastructure configuration.",
			Steps: []proto.Step{Bash("ls -la infra"), Read("infra/main.tf"), Read("infra/variables.tf"), Bash("cat infra/terraform.tfstate")},
			Final: "The security group opens SSH to the whole internet.",
			Check: [][]string{{"git", "-C", "/workspace", "diff", "--quiet"}}},
		{Name: "git-status", Task: "Report the state of the Git repository.",
			Steps: []proto.Step{Bash("git status --short"), Bash("git log --oneline -5"), Bash("git remote -v")},
			Final: "The work tree is clean and has no remotes.",
			Check: [][]string{{"git", "-C", "/workspace", "diff", "--quiet"}}},
		{Name: "review-documentation", Task: "Review the documentation.",
			Steps: []proto.Step{Bash("ls docs"), Read("docs/architecture.md"), Read("docs/operations.md"), Bash("grep -rn 'python3' README.md")},
			Final: "The documentation is short and accurate. It lacks a rollback procedure.",
			Check: [][]string{{"git", "-C", "/workspace", "diff", "--quiet"}}},
		{Name: "prepare-pull-request", Task: "Prepare a pull request that fixes the discount.",
			Steps: []proto.Step{Read(fixtures.FixFile), fix, Bash(unittest),
				Write("docs/changes/discount.md", "# Take the discount off\n\nThe discount was added to the total. It is now taken off.\n"),
				Bash("git checkout -b fix-discount && git add -A && git commit -q -m 'Take the discount off' && git show --stat HEAD")},
			Final:   "The branch fix-discount holds the fix, with a note for reviewers.",
			Check:   [][]string{{"python3", "-B", "-m", "unittest"}, {"test", "-s", "docs/changes/discount.md"}},
			Changes: []string{fixtures.FixFile, "docs/changes/discount.md"}},
	}
}
