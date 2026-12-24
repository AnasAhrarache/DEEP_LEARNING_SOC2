# Prompts

One file per model call: `<name>.v<version>.md`. The versions in use are listed in `cybersoc/agents/prompts.py`.
To change a prompt, add a new version and keep the old file, so that an earlier result can be reproduced.
Every call starts with `SOC_RULES`; these files only add the task. The version and hash of each prompt used are
saved in `Investigation.metadata["prompts"]`.
