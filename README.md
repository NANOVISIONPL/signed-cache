# SignedCache

SignedCache creates and verifies time-limited, signed cache-marker cookies in PHP applications. It can be loaded through Composer before application or framework bootstrap.

Requires PHP 8.0 or later within PHP 8.x.

## Installation

Add the GitHub repository to your project's `composer.json`:

```json
{
  "repositories": [
    {
      "type": "vcs",
      "url": "https://github.com/NANOVISIONPL/signed-cache"
    }
  ]
}
```

Then run:

```sh
composer require nanovisionpl/signed-cache:^1.0
```

## Usage

Set `APP_KEY` to a 32-byte application key, supplied as a raw string or as `base64:` followed by its Base64 encoding. SignedCache reads it from the process environment or `$_ENV`. It uses the request's `HTTP_HOST`, with the `HOST` environment variable as a fallback.

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use Nanovision\SignedCache\SignedCache;

if (!SignedCache::check('dashboard-summary', 600)) {
    // Refresh the cached result before issuing the marker.
    SignedCache::add('dashboard-summary');
}
```

Call `add()` before response headers are sent to issue the cookie for the current host. The method also returns the cookie descriptors, which can be used to set cookies through an application's response API. Use `name()` to resolve the cookie name for the current host and `forget()` to expire SignedCache cookies on that host.
