<?php
declare(strict_types=1);
if ($argc!==3 || !in_array($argv[2], ['3.0.0','3.0.2'], true)) { throw new RuntimeException('Unexpected fixture input'); }
require $argv[1].'/vendor/autoload.php';
$expected=$argv[2];
if (Composer\InstalledVersions::getPrettyVersion('psr/log')!==$expected || Composer\InstalledVersions::getPrettyVersion('psr/container')!=='2.0.2') { throw new RuntimeException('Wrong locked package version'); }
$log=new Psr\Log\NullLogger();
if (!$log instanceof Psr\Log\LoggerInterface) { throw new RuntimeException('Logger interface incompatible'); }
$log->info('fixture synthetic message', ['result'=>42]);
$log->log(Psr\Log\LogLevel::DEBUG, 'fixture direct log call');
$container=new class implements Psr\Container\ContainerInterface {
    public function has(string $id): bool { return $id==='logger'; }
    public function get(string $id) { return $this->has($id) ? new Psr\Log\NullLogger() : null; }
};
if (!$container->has('logger') || $container->has('unknown') || !$container->get('logger') instanceof Psr\Log\LoggerInterface) { throw new RuntimeException('Container interface check failed'); }
$container->get('logger')->warning('fixture container logger call');
echo "PASS PHP ".PHP_VERSION." psr/log $expected and psr/container 2.0.2: verified class autoload, logger interface calls and container fixture behavior\n";
