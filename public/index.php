<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use ThreatSuite\Core\App;
use ThreatSuite\Core\Request;

$basePath = dirname(__DIR__);
$app = new App($basePath);
$request = Request::fromGlobals();
$response = $app->handle($request);

$csp = (string) $app->config->get('security.csp', "default-src 'self'");
$response->send($csp, $request->isHttps());
