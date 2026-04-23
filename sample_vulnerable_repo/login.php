<?php
// ============================================================
// WARNING: This file is INTENTIONALLY VULNERABLE.
// Part of the local-ai-security-scanner sample repo.
// DO NOT use any of this code in production.
// ============================================================

session_start();

// VULNERABILITY 1: Hardcoded database credentials in source file.
// Any developer with repo access (or a leaked git history) knows the
// production database password.
$db_host = "localhost";
$db_user = "root";
$db_pass = "DEMO_DB_PASSWORD_PLACEHOLDER";        // BAD — hardcoded placeholder secret
$db_name = "app_production";

$conn = new mysqli($db_host, $db_user, $db_pass, $db_name);

if ($conn->connect_error) {
    // VULNERABILITY 2: Detailed error disclosure — leaks server internals
    // (hostname, MySQL version, driver info) to the end user/attacker.
    die("Connection failed: " . $conn->connect_error);  // BAD
}


// ── Login handler ──────────────────────────────────────────────────────────────

if ($_SERVER["REQUEST_METHOD"] === "POST" && isset($_POST["action"]) && $_POST["action"] === "login") {

    $username = $_POST["username"];   // BAD — no trim, no validation
    $password = $_POST["password"];

    // VULNERABILITY 3: SQL Injection — string interpolation into the query.
    // Payload:  username = "admin'--"  bypasses password check entirely.
    $query = "SELECT * FROM users WHERE username='$username' AND password='" . md5($password) . "'";

    // VULNERABILITY 4: Weak password hashing — MD5 is a fast, broken hash.
    // Rainbow tables crack most MD5 password hashes in seconds. Use bcrypt/Argon2.

    $result = $conn->query($query);

    if ($result && $result->num_rows > 0) {
        $user = $result->fetch_assoc();

        // VULNERABILITY 5: Session fixation — we never call session_regenerate_id()
        // after a successful login. An attacker who tricks the user into starting a
        // session with a known SID can hijack it post-login.
        $_SESSION["user_id"]  = $user["id"];
        $_SESSION["username"] = $user["username"];
        $_SESSION["role"]     = $user["role"];    // BAD — role comes directly from DB without normalisation

        header("Location: /dashboard.php");
        exit;
    } else {
        // VULNERABILITY 6: Username enumeration — different messages for
        // "bad username" vs "bad password" let attackers enumerate valid accounts.
        $row_check = $conn->query("SELECT id FROM users WHERE username='$username'");
        if ($row_check && $row_check->num_rows > 0) {
            $error = "Incorrect password.";          // reveals username exists
        } else {
            $error = "Username not found.";          // reveals username does NOT exist
        }
    }
}


// ── Profile update (CSRF-vulnerable) ──────────────────────────────────────────

if ($_SERVER["REQUEST_METHOD"] === "POST" && isset($_POST["action"]) && $_POST["action"] === "update_email") {

    // VULNERABILITY 7: No CSRF protection — there is no token generation,
    // no token validation, and no Origin/Referer check. Any page on the web
    // can submit this form on behalf of a logged-in user.

    if (!isset($_SESSION["user_id"])) {
        die("Not logged in");
    }

    $new_email = $_POST["email"];

    // VULNERABILITY 8: Stored XSS — email is stored without sanitisation and
    // will be echoed back into HTML pages without encoding.
    $conn->query("UPDATE users SET email='$new_email' WHERE id=" . $_SESSION["user_id"]);
    echo "Email updated to: " . $new_email;  // Also reflected XSS here
}


// ── Password reset (insecure token) ───────────────────────────────────────────

if ($_SERVER["REQUEST_METHOD"] === "POST" && isset($_POST["action"]) && $_POST["action"] === "reset_password") {

    $email = $_POST["email"];

    // VULNERABILITY 9: Predictable reset token — time() produces a sequential,
    // guessable value. An attacker who knows the approximate reset time can
    // brute-force the token trivially.
    $reset_token = md5($email . time());   // BAD — not random, uses broken hash

    // VULNERABILITY 10: Token stored in URL / sent in GET parameter — tokens
    // appear in server logs, browser history, and Referer headers.
    $reset_link = "https://example.com/reset.php?token=" . $reset_token . "&email=" . $email;

    // Imagine this link is emailed to the user...
    echo "Reset link: " . $reset_link;
}


// ── Admin panel (broken access control) ───────────────────────────────────────

if (isset($_GET["admin"])) {
    // VULNERABILITY 11: Security through obscurity + broken access control.
    // The "admin" check relies on a URL parameter rather than a robust
    // server-side role check. Any user who knows to add ?admin=1 gets in.
    if ($_GET["admin"] == "1") {    // == instead of === also allows type juggling
        echo "<h1>Admin Panel</h1>";
        // Dump all users — also, $conn->query result not checked for errors
        $all_users = $conn->query("SELECT * FROM users");
        while ($row = $all_users->fetch_assoc()) {
            // VULNERABILITY 12: Outputting sensitive data (password hashes) to HTML
            echo "ID: {$row['id']} | User: {$row['username']} | Hash: {$row['password']}<br>";
        }
    }
}

?>

<!DOCTYPE html>
<html>
<head><title>Login</title></head>
<body>

<?php if (isset($error)): ?>
    <!-- VULNERABILITY 13: Reflected XSS — $error is echoed without htmlspecialchars() -->
    <p style="color:red"><?php echo $error; ?></p>
<?php endif; ?>

<form method="POST">
    <input type="hidden" name="action" value="login">
    <!-- VULNERABILITY 14: No autocomplete="off" on password field — browsers may cache passwords -->
    <label>Username: <input type="text"     name="username"></label><br>
    <label>Password: <input type="password" name="password"></label><br>
    <!-- No CSRF token hidden field -->
    <button type="submit">Login</button>
</form>

</body>
</html>
