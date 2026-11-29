<?php

declare(strict_types=1);

namespace PhpIssuesChecker;

/** Creates an explicitly requested, bearer-token-protected FPM report script. */
final class FpmEndpointInstaller
{
    public function install(string $path): string
    {
        if ($path === '' || $path[0] !== DIRECTORY_SEPARATOR) {
            throw new \InvalidArgumentException('The endpoint destination must be an absolute path.');
        }
        if (file_exists($path)) {
            throw new \RuntimeException(sprintf('Refusing to overwrite existing file: %s', $path));
        }
        if (!is_dir(dirname($path)) || !is_writable(dirname($path))) {
            throw new \RuntimeException(sprintf('Destination directory does not exist or is not writable: %s', dirname($path)));
        }

        $token = bin2hex(random_bytes(32));
        $script = <<<'PHP'
<?php

declare(strict_types=1);

// Remove this file after collecting the report. Keep the token in the FPM pool environment.
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    exit;
}

$expected = getenv('PHP_ISSUES_CHECKER_TOKEN');
$authorization = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
if (!is_string($expected) || $expected === '' || !preg_match('/^Bearer (.+)$/i', $authorization, $matches) || !hash_equals($expected, $matches[1])) {
    http_response_code(404);
    exit;
}

$autoload = getenv('PHP_ISSUES_CHECKER_AUTOLOAD');
if (!is_string($autoload) || $autoload === '' || !is_file($autoload)) {
    $autoload = ($_SERVER['DOCUMENT_ROOT'] ?? '') . '/vendor/autoload.php';
}
if (!is_file($autoload)) {
    http_response_code(500);
    exit('Checker autoloader is unavailable.');
}
require $autoload;

header('Content-Type: text/plain; charset=utf-8');
$report = (new \PhpIssuesChecker\Checker())->run();
echo implode("\n", (new \PhpIssuesChecker\Report\TextReporter())->render($report));
PHP;

        $handle = @fopen($path, 'x');
        if ($handle === false) {
            throw new \RuntimeException(sprintf('Cannot create endpoint file: %s', $path));
        }
        try {
            if (fwrite($handle, $script) === false) {
                throw new \RuntimeException(sprintf('Cannot write endpoint file: %s', $path));
            }
        } catch (\Throwable $e) {
            fclose($handle);
            @unlink($path);
            throw $e;
        }
        fclose($handle);
        @chmod($path, 0644);

        return $token;
    }
}
