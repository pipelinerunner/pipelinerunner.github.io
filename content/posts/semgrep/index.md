+++
title = 'Writing Custom Semgrep Rules to Detect Vulnerabilities in DVWA'
date = 2025-10-06T13:03:51-04:00
draft = false
+++

As an application security engineer, I've always believed that the best way to
sharpen your skills is through hands-on practice with real-world (or at least
realistically flawed) codebases. Recently, I embarked on a personal project to
deepen my understanding of static application security testing (SAST) tools,
focusing on Semgrep. I targeted the **Damn Vulnerable Web Application (DVWA)**
project, a classic playground for security testing, and wrote custom rules to
detect common vulnerabilities in its PHP code. 

In this post, I'll share my journey of learning Semgrep by writing custom rules
against the DVWA project. Along the way, I'll explain what Semgrep is, why
custom rules matter, and how to create them using real vulnerability examples
from DVWA.

## What is Semgrep?

**Semgrep** (short for "semantic grep") is a static analysis tool that matches code patterns in source files. Unlike regex-based searches, Semgrep understands code structure, so rules can be written in a way that is both language-aware and context-sensitive.

The problem Semgrep solves? Developers and security teams need quick, accurate detection of patterns that lead to exploits, without false positives drowning out real risks. It achieves this through **structural pattern matching**: you define "patterns" that describe vulnerable code shapes (e.g., unsanitized user input flowing to a database query). Semgrep then traverses your codebase, matching these against abstract syntax trees (ASTs) for precise, context-aware detection. For taint analysis, it tracks "dirty" data (sources like user inputs) propagating to "sinks" (dangerous functions) unless sanitized.

At its core, Semgrep lets you:

* **Search**: Find insecure code patterns across a codebase.
* **Enforce**: Apply security policies, coding standards, or framework-specific best practices.
* **Prevent regressions**: Just as QA engineers write automated tests for bugs, security engineers can write Semgrep rules to ensure vulnerabilities don’t reappear.

With that foundation, I turned to DVWA as my testing ground to put these features into practice.

## The Target: DVWA Project

DVWA (Damn Vulnerable Web Application) is a deliberately insecure PHP/MySQL web application designed for security professionals to practice their skills legally. It contains various vulnerability types including SQL injection, command injection, XSS, CSRF, and more. DVWA serves as an ideal target for developing custom security rules because:

1. **Known vulnerabilities**: We can validate our rules against confirmed security issues
2. **Real-world patterns**: The vulnerabilities mirror those found in production applications
3. **Educational value**: It provides clear examples of what not to do in secure coding

These qualities made DVWA perfect for experimenting with Semgrep, especially when it came to crafting custom rules beyond the basics.

## Why Write Custom Rules?

The public Semgrep registry already has thousands of rules, so why write your own? The answer is precision and context.

Think of it like a QA engineer finding a new bug. After fixing it, they write a **regression test** to ensure that specific bug never reappears. For an application security engineer, a custom Semgrep rule is our regression test for a vulnerability. When you discover a new vulnerability pattern—perhaps unique to your company's framework or a library you use—you can codify that knowledge into a custom rule. This allows you to:

  * **Scale Your Findings:** Scan your entire codebase for that specific issue in minutes.
  * **Prevent Recurrence:** Integrate the rule into your CI/CD pipeline to block new code that introduces the same vulnerability.
  * **Codify Knowledge:** Create a library of security rules tailored to your organization's specific tech stack and risk profile.

Now that we understand the value of custom rules, let's build one from scratch. We'll start with one of the most critical vulnerabilities: command injection.

## Example 1: Command Injection

Semgrep rules live in YAML files (often `.yaml` or `.semgrep`). A basic rule has:
- **id**: Unique identifier.
- **languages**: Target languages (e.g., `php`).
- **severity/message**: Alert details, tied to CWE/OWASP.
- **pattern**: The vuln shape (for simple matches) or taint setup (sources → sinks).
- **mode: taint** (optional): For dataflow tracking.

Let's build one step-by-step using a DVWA example: command injection in the "Command Injection" module. Here, user input from `$_GET` flows unsanitized to `shell_exec()`, executing arbitrary shell commands (e.g., `127.0.0.1 & ping -c 3 google.com` pings a site via the app).

### Step 1: Identify the Vulnerability Pattern

Let's examine the vulnerable code from DVWA's low-security command injection module:

From DVWA's `vulnerabilities/exec/source/low.php`:
```php
if (isset($_GET['ip']) && $_GET['ip'] != "") {
    $cmd = ($GLOBALS["os"]=="Windows") ? "ping " : "ping6 ";
    $cmd .= "-c 3 ";
    $cmd .= $_GET['ip'];
    echo "<pre>" . shell_exec($cmd) . "</pre>";
}
```
Here we can identify the key elements: the source is `$_GET['ip']` (user-controlled input), the sink is `shell_exec($cmd)` (dangerous function), and there's no sanitization in between which results in Remote Code Execution.

### Step 2: Define Sources, Sinks, and Sanitizers

- **Sources**: User-controlled inputs like `$_GET`, `$_POST`.
- **Sinks**: Shell spawners like `shell_exec`, `system`.
- **Sanitizers**: Escapers like `escapeshellarg`.

### Step 3: Craft the YAML Rule

Here's the complete rule in YAML format:

```yaml
rules:
- id: tainted-exec
  languages:
  - php
  severity: WARNING
  message: >-
    User input is passed to a function that executes a shell command. This can lead to remote code execution.
  metadata:
    cwe:
    - "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"
    category: security
    technology:
    - php
    owasp:
    - A03:2021 - Injection
    references:
    - https://owasp.org/Top10/A03_2021-Injection
    subcategory:
    - vuln
    impact: HIGH
    likelihood: MEDIUM
    confidence: MEDIUM
  mode: taint
  pattern-sources:
  - patterns:
    - pattern-either:
      - pattern: $_GET
      - pattern: $_POST
      - pattern: $_COOKIE
      - pattern: $_REQUEST
      - pattern: file_get_contents('php://input')
  pattern-sanitizers:
  - patterns:
    - pattern-either:
      - pattern: escapeshellcmd(...)
      - pattern: escapeshellarg(...)
  pattern-sinks:
  - patterns:
    - pattern-either:
      - pattern: exec(...)
      - pattern: system(...)
      - pattern: passthru(...)
      - patterns:
        - pattern: proc_open(...)
        - pattern-not: proc_open([...], ...)
      - pattern: popen(...)
      - pattern: expect_popen(...)
      - pattern: shell_exec(...)
      - pattern: |
          `...`
```
Breakdown:
- **pattern-sources**: Catches superglobals or raw input as taint origins.
- **pattern-sanitizers**: Whitelists safe functions; flow breaks if hit.
- **pattern-sinks**: Matches shell functions, with a metavariable `...` for args.
- The backtick `` `...` `` is specifically included to catch PHP's inline shell execution operator, like `` `ls` ``.

### Step 4: Test It

Run: `semgrep --config=command-injection.yaml path/to/dvwa`. It flags the DVWA snippet with your message, confidence score, and fix suggestion (e.g., "Wrap in escapeshellarg").

Use `pattern-not` for exclusions (e.g., ignore test files) or metavariables for deeper matching, like `pattern: system($ARG0)` to track specific args.

With command injection covered, let's tackle another critical vulnerability class that follows similar taint analysis principles but requires more sophisticated sink detection: SQL injection.

## Example 2: SQL Injection 

SQL Injection is similar, but it involves injecting malicious SQL queries into an application's database interaction.

### The Vulnerable Code

DVWA has a page where you can look up a user by their ID. The code is a classic example of unsafe database querying:

```php
<?php

if( isset( $_REQUEST[ 'Submit' ] ) ) {
	// Get input
	$id = $_REQUEST[ 'id' ];

	// Check database
	$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
	$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query );
    
    // ... (rest of the code to display results) ...
}

?>
```

Just like before, the user-controlled `$id` variable is embedded directly into the SQL query string. An attacker could enter an ID like `1' OR '1'='1` to dump all user data from the table.

### The Semgrep Rule

We can use taint mode again, but the sink is more nuanced. The sink isn't just one function call; it's the act of building a SQL query string using tainted data. To catch this, we'll focus on detecting tainted data interpolated into SQL-like strings rather than direct function calls.

```yaml
rules:
- id: tainted-sql-string
  languages:
  - php
  severity: ERROR
  message: User data flows into this manually-constructed SQL string. Use prepared statements instead.
  metadata:
    cwe: "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"
    owasp: "A03:2021 - Injection"
  mode: taint
  pattern-sanitizers:
  - pattern-either:
    - pattern: mysqli_real_escape_string(...)
  pattern-sources:
  - patterns:
    - pattern-either:
      - pattern: $_GET
      - pattern: $_POST
      - pattern: $_REQUEST
  pattern-sinks:
  - patterns:
    - pattern: |
        "...$EXPR..."
    - metavariable-regex:
        metavariable: $EXPR
        regex: (?is).*\b(select|delete|insert|update|drop)\b.*
```

**Let's dissect this clever sink definition:**

  * `pattern-sources` and `pattern-sanitizers` are similar to our previous rule, identifying user input and proper escaping functions.
  * `pattern-sinks`: This is where the magic happens.
      * `pattern: | "...$EXPR..."`: This pattern looks for any string that contains an interpolated variable (`$EXPR`). This matches our vulnerable line: `$query = "... user_id = '$id';";`.
      * `metavariable-regex`: This is a powerful feature that adds a condition. It tells Semgrep: "Only consider it a sink if the *entire string literal* (`$EXPR`) also matches this regular expression."
      * `regex: (?is).*\b(select|delete|insert|...)\b.*`: This regex checks if the string contains common SQL keywords.

In plain English, this sink finds any tainted variable being used inside a string that looks like a SQL query. This is a robust way to detect unsafe, manually constructed SQL queries. This approach may trigger some false positives, as not every string containing SQL keywords is necessarily executed. However, it’s a good balance between accuracy and recall.

## Limitations and Considerations

While Semgrep is powerful, it has important limitations to understand:

### Limited Cross-File Analysis

Semgrep Community Edition primarily operates on a per-file basis. Its interprocedural analysis has limitations, especially with PHP's include mechanisms (`require_once`, `include`, etc.). For example, if a tainted source exists in one PHP file that's imported into another file containing the sink, Semgrep's taint analysis may not detect the vulnerability across file boundaries.

Consider this scenario:
```php
// user_input.php
$user_data = $_GET['data'];

// vulnerable.php
require_once 'user_input.php';
system("echo " . $user_data);  // Semgrep might miss this
```

### Performance Trade-offs

Complex taint analysis rules can impact scanning performance. Balance thoroughness with practical scanning times, especially in CI/CD pipelines.

### Language-Specific Quirks

Each language has unique features that may not be fully supported. PHP's dynamic features, variable variables, and eval constructs can be particularly challenging.

## Conclusion

Semgrep is an incredibly powerful and flexible tool that belongs in every security-conscious developer's toolkit. By learning to write custom rules, you can move beyond generic scanning and create a security program that is precisely tailored to your codebase and its unique risks. Using a vulnerable-by-design application like DVWA is an excellent way to practice and hone this skill.
