<?php

// fastvuln Composer plugin, installed by `fastvuln hook install composer`.
//
// Composer fires pre-operations-exec once it knows every version it is about
// to install, before it downloads the packages. One
// `fastvuln check --stdin --sync` call checks them all. Project plugins that
// are already installed, and pre-install-cmd and pre-update-cmd scripts, run
// earlier: they are outside this check.
//
// Blocks the install: malware; a vulnerability at or above
// FASTVULN_FATAL_SEVERITY (default high; "none" only warns); no database, or
// one without Packagist; a stale database (FASTVULN_ALLOW_STALE=1 only
// warns); and fastvuln itself failing. Lower vulnerabilities and versions
// without an answer, such as branches, warn; FASTVULN_STRICT=1 refuses the
// latter. FASTVULN_BIN, FASTVULN_MAX_AGE, FASTVULN_SYNC=0,
// FASTVULN_SYNC_TIMEOUT and FASTVULN_CACHE_DIR are read as by the Bun
// scanner; FASTVULN_HOOK=0 turns the plugin off for one command.

namespace Fastvuln\Composer;

use Composer\Composer;
use Composer\DependencyResolver\Operation\InstallOperation;
use Composer\DependencyResolver\Operation\UpdateOperation;
use Composer\EventDispatcher\EventSubscriberInterface;
use Composer\Factory;
use Composer\Installer\InstallerEvent;
use Composer\IO\IOInterface;
use Composer\Plugin\PluginInterface;
use Symfony\Component\Console\Formatter\OutputFormatter;

final class FastvulnPlugin implements PluginInterface, EventSubscriberInterface
{
    private const BIN = "{{.Bin}}";
    private const RANK = ['unknown' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];
    private const TIMEOUT_S = 30; // the sync in front of the check takes at most 20 s

    /** @var array<string, string|null> composer.json and the lock as the command found them; null: no file */
    private static $before = [];

    public static function getSubscribedEvents(): array
    {
        return ['pre-operations-exec' => ['onPreOperationsExec', PHP_INT_MAX]];
    }

    public function activate(Composer $composer, IOInterface $io): void
    {
        // Composer writes the new lock before it fires the event. Keep the
        // old one, so that a refused update can put it back.
        $json = Factory::getComposerFile();
        $lock = pathinfo($json, PATHINFO_EXTENSION) === 'json' ? substr($json, 0, -4) . 'lock' : $json . '.lock';
        foreach ([$json, $lock] as $file) {
            $path = self::absolute($file);
            if (!array_key_exists($path, self::$before)) {
                self::$before[$path] = is_file($path) ? (string) file_get_contents($path) : null;
            }
        }
    }

    public function deactivate(Composer $composer, IOInterface $io): void
    {
    }

    public function uninstall(Composer $composer, IOInterface $io): void
    {
    }

    public function onPreOperationsExec(InstallerEvent $event): void
    {
        if (self::flag('FASTVULN_HOOK', ['0', 'false', 'no'])) {
            return;
        }
        $transaction = $event->getTransaction();
        $queries = self::queries($transaction === null ? [] : $transaction->getOperations());
        if ($queries === []) {
            return;
        }
        $io = $event->getIO();
        try {
            $this->check($queries, $io);
        } catch (\Throwable $e) {
            $this->restore($io);
            // Composer draws the exception in a box that cuts long lines:
            // print the findings whole, and keep the exception short.
            $io->writeError('<error>' . OutputFormatter::escape($e->getMessage()) . '</error>', true, IOInterface::QUIET);
            throw new \RuntimeException('fastvuln refused the install; nothing was installed');
        }
    }

    /** The package versions a transaction would install, once each. */
    private static function queries(array $operations): array
    {
        $out = [];
        foreach ($operations as $op) {
            if ($op instanceof UpdateOperation) {
                $package = $op->getTargetPackage();
            } elseif ($op instanceof InstallOperation) {
                $package = $op->getPackage();
            } else {
                continue;
            }
            if ($package->getDistType() === 'path') {
                continue; // a local directory, not a published version
            }
            $query = ['ecosystem' => 'Packagist', 'name' => $package->getName(), 'version' => $package->getPrettyVersion()];
            $out[$query['name'] . '@' . $query['version']] = $query;
        }
        return array_values($out);
    }

    private function check(array $queries, IOInterface $io): void
    {
        $warn = static function (string $message) use ($io): void {
            $io->writeError('<warning>' . OutputFormatter::escape($message) . '</warning>');
        };
        [$report, $stderr] = self::run($queries);

        foreach (preg_split('/\R/', $stderr) as $line) {
            if (preg_match('/^(fastvuln: suppressed |fastvuln: aikido |aikido: sync failed:)/', $line)) {
                $warn($line);
            }
        }
        if (!empty($report['sync']['error'])) {
            $warn("fastvuln: sync failed ({$report['sync']['error']}); checking against the installed database");
        }
        $db = $report['database'];
        $missing = $db['status'] === 'missing' ? 'fastvuln: no local database; run `fastvuln sync`' : '';
        if ($db['status'] === 'stale') {
            $age = isset($db['age_seconds']) ? round($db['age_seconds'] / 3600) : '?';
            $message = "fastvuln: vulnerability database is stale (verified {$age}h ago); run `fastvuln sync`";
            if (!self::flag('FASTVULN_ALLOW_STALE', ['1', 'true', 'yes'])) {
                throw new \RuntimeException($message);
            }
            $warn("$message (FASTVULN_ALLOW_STALE is set)");
        }

        $threshold = getenv('FASTVULN_FATAL_SEVERITY') ?: 'high';
        $strict = self::flag('FASTVULN_STRICT', ['1', 'true', 'yes']);
        $blocked = [];
        foreach ($report['results'] as $r) {
            $reason = $r['reason'] ?? '';
            if ($reason === 'no_database') {
                $missing = $missing ?: 'fastvuln: the local database has no Packagist data; sync from a stream that publishes Packagist';
            } elseif ($r['verdict'] === 'unknown') {
                $what = "no answer for {$r['name']}@{$r['version']} ($reason)";
                if ($strict) {
                    $blocked[] = $what;
                } else {
                    $warn("fastvuln: $what");
                }
            }
            foreach ($r['findings'] ?? [] as $f) {
                $malware = $f['kind'] === 'malware';
                $fatal = $malware || ($threshold !== 'none' && (self::RANK[$f['severity']] ?? 0) >= (self::RANK[$threshold] ?? 3));
                $kind = $malware ? 'malicious package' : "{$f['severity']} vulnerability";
                $what = "$kind in {$r['name']}@{$r['version']}: {$f['ids'][0]} https://osv.dev/vulnerability/{$f['ids'][0]}";
                if ($fatal) {
                    $blocked[] = $what;
                } else {
                    $warn("fastvuln: $what");
                }
            }
        }
        if ($blocked !== []) {
            throw new \RuntimeException("fastvuln blocked the install:\n  " . implode("\n  ", $blocked) . ($missing === '' ? '' : "\n$missing"));
        }
        if ($missing !== '') {
            throw new \RuntimeException($missing);
        }
    }

    /** @return array{0: array, 1: string} the report and what fastvuln wrote to stderr */
    private static function run(array $queries): array
    {
        $bin = getenv('FASTVULN_BIN') ?: self::BIN;
        $args = [$bin, 'check', '--stdin', '--json', '--trigger', 'install:composer'];
        if (!self::flag('FASTVULN_SYNC', ['0', 'false', 'no'])) {
            $args[] = '--sync';
            if (getenv('FASTVULN_SYNC_TIMEOUT')) {
                array_push($args, '--sync-timeout', getenv('FASTVULN_SYNC_TIMEOUT'));
            }
        }
        if (getenv('FASTVULN_MAX_AGE')) {
            array_push($args, '--max-age', getenv('FASTVULN_MAX_AGE'));
        }
        // Files, not pipes: nothing blocks, so the deadline always holds.
        $files = [tmpfile(), tmpfile(), tmpfile()];
        fwrite($files[0], json_encode($queries, JSON_THROW_ON_ERROR));
        rewind($files[0]);
        $process = @proc_open($args, $files, $pipes);
        if ($process === false) {
            throw new \RuntimeException("fastvuln: cannot run $bin (set FASTVULN_BIN)");
        }
        $deadline = microtime(true) + self::TIMEOUT_S;
        while (($status = proc_get_status($process))['running']) {
            if (microtime(true) > $deadline) {
                proc_terminate($process, 9);
                throw new \RuntimeException('fastvuln: no answer within ' . self::TIMEOUT_S . ' s');
            }
            usleep(5000);
        }
        proc_close($process);
        rewind($files[1]);
        rewind($files[2]);
        $stderr = (string) stream_get_contents($files[2]);
        $report = json_decode((string) stream_get_contents($files[1]), true);
        if (!isset($report['database']['status'], $report['results']) || count($report['results']) !== count($queries)) {
            throw new \RuntimeException("fastvuln: $bin check failed (exit {$status['exitcode']}; set FASTVULN_BIN if the path is wrong): " . substr(trim($stderr), 0, 300));
        }
        return [$report, $stderr];
    }

    private function restore(IOInterface $io): void
    {
        $json = self::absolute(Factory::getComposerFile());
        foreach (self::$before as $path => $content) {
            if (dirname($path) !== dirname($json) || (is_file($path) ? file_get_contents($path) : null) === $content) {
                continue;
            }
            if ($content === null ? @unlink($path) : @file_put_contents($path, $content) !== false) {
                $io->writeError('fastvuln: put ' . basename($path) . ' back as it was');
            } else {
                $io->writeError('<warning>fastvuln: could not put ' . basename($path) . ' back</warning>');
            }
        }
    }

    private static function absolute(string $file): string
    {
        $dir = realpath(dirname($file));
        return ($dir === false ? dirname($file) : $dir) . DIRECTORY_SEPARATOR . basename($file);
    }

    private static function flag(string $name, array $values): bool
    {
        return in_array(getenv($name), $values, true);
    }
}
