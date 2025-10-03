# HighPer Security

Enterprise security management with comprehensive compliance frameworks and advanced threat protection.

## Features

- 🛡️ **Multi-Layer Security**: Input validation, XSS protection, CSRF prevention
- 🔐 **Enterprise Compliance**: OWASP Top 10, SOC 2, ISO 27001 compliance
- ⚡ **Async Processing**: Non-blocking security checks with AMPHP
- 🎯 **Threat Detection**: Real-time security monitoring and alerting
- 📊 **Security Audit**: Comprehensive logging and compliance reporting
- 🔧 **Configurable Rules**: Customizable security policies

## Installation

```bash
composer require highperapp/security
```

## Quick Start

```php
<?php
use HighPerApp\HighPer\Security\SecurityManager;

$security = new SecurityManager([
    'csrf_protection' => true,
    'xss_protection' => true,
    'sql_injection_detection' => true
]);

// Validate user input
$input = $_POST['user_data'];
$isSecure = yield $security->validateInput($input);

if ($isSecure) {
    // Process secure input
} else {
    // Handle security threat
    $threats = $security->getDetectedThreats();
}
```

## Security Features

### CSRF Protection
```php
// Generate CSRF token
$token = yield $security->generateCSRFToken();

// Validate CSRF token
$isValid = yield $security->validateCSRFToken($_POST['csrf_token']);
```

### XSS Protection
```php
// Sanitize user input
$cleanData = yield $security->sanitizeInput($userInput);

// Advanced XSS detection
$hasXSS = yield $security->detectXSS($htmlContent);
```

### SQL Injection Detection
```php
// Check for SQL injection patterns
$isSafe = yield $security->validateSQLInput($query);
```

## Requirements

- PHP 8.2+
- AMPHP v3+
- highperapp/crypto for encryption features

## License

MIT