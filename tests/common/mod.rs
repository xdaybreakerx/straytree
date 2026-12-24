//! Reading `--verbose` output: a row wraps over several lines and lists its commands below.

#![allow(dead_code)]

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_command(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("git -C ") || line.starts_with("lsof ")
}

/// The block for one repository: its title line and everything up to the next blank line.
pub fn repo_block(text: &str, name: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .skip_while(|l| *l != name && !l.starts_with(&format!("{name} · ")))
        .take_while(|l| !l.is_empty())
        .collect();
    assert!(!lines.is_empty(), "no repository `{name}` in:\n{text}");
    lines.join("\n")
}

/// One row as `label · head · fact · fact`, then one command per line. Wrapping is undone,
/// so a test need not know where the lines broke.
pub fn row(text: &str, label: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| {
            indent(l) > 0
                && l.trim_start()
                    .strip_prefix(label)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with("  "))
        })
        .unwrap_or_else(|| panic!("no row `{label}` in:\n{text}"));
    let depth = indent(lines[start]);
    let mut facts: Vec<String> = lines[start]
        .trim()
        .split("  ")
        .map(str::trim)
        .filter(|cell| !cell.is_empty())
        .map(str::to_owned)
        .collect();
    let mut commands = Vec::new();
    for line in lines[start + 1..]
        .iter()
        .take_while(|l| !l.is_empty() && indent(l) > depth)
    {
        if is_command(line) {
            commands.push(line.trim().to_owned());
        } else {
            facts.push(line.trim().to_owned());
        }
    }
    let mut out = vec![facts.join(" · ")];
    out.extend(commands);
    out.join("\n")
}
