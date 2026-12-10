<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Spiral\RoadRunner\Http\PSR7Worker;
use Spiral\RoadRunner\Worker;

require __DIR__ . '/vendor/autoload.php';

$factory = new Psr17Factory();
$http = new PSR7Worker(Worker::create(), $factory, $factory, $factory);

while (($req = $http->waitRequest()) !== null) {
    $headers = [];
    foreach ($req->getHeaders() as $name => $values) {
        $headers[$name] = $values;
    }

    $body = json_encode([
        'path' => $req->getUri()->getPath(),
        'query' => (object) $req->getQueryParams(),
        'cookies' => (object) $req->getCookieParams(),
        'attributes' => (object) $req->getAttributes(),
        'headers' => (object) $headers,
    ], JSON_THROW_ON_ERROR);

    $http->respond(new Response(200, ['Content-Type' => 'application/json'], $body));
}
