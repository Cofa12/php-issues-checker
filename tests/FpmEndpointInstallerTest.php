<?php

declare(strict_types=1);

namespace PhpIssuesChecker\Tests;

use PhpIssuesChecker\FpmEndpointInstaller;
use PHPUnit\Framework\TestCase;

final class FpmEndpointInstallerTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/php-issues-checker-' . bin2hex(random_bytes(8));
        mkdir($this->directory, 0700);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->directory . '/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->directory);
    }

    public function testCreatesProtectedEndpointAndReturnsRandomToken(): void
    {
        $path = $this->directory . '/report.php';
        $token = (new FpmEndpointInstaller())->install($path);

        self::assertSame(64, strlen($token));
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $token);
        self::assertFileExists($path);
        self::assertStringContainsString("getenv('PHP_ISSUES_CHECKER_TOKEN')", (string) file_get_contents($path));
        self::assertStringContainsString('hash_equals($expected, $matches[1])', (string) file_get_contents($path));
        self::assertStringContainsString("(\$_SERVER['REQUEST_METHOD'] ?? '') !== 'POST'", (string) file_get_contents($path));
        self::assertStringNotContainsString($token, (string) file_get_contents($path));
    }

    public function testRefusesToOverwriteExistingEndpoint(): void
    {
        $path = $this->directory . '/existing.php';
        file_put_contents($path, 'leave this file alone');

        $this->expectException(\RuntimeException::class);
        (new FpmEndpointInstaller())->install($path);
    }

    public function testRequiresAbsoluteDestination(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new FpmEndpointInstaller())->install('relative/report.php');
    }
}
