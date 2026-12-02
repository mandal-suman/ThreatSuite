<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

use ThreatSuite\Core\Exceptions\NotFoundException;

final class Router
{
    /** @var list<array{method: string, pattern: string, regex: string, paramNames: list<string>, handler: callable, middleware: list<callable>}> */
    private array $routes = [];

    /** @param list<callable> $middleware */
    public function get(string $pattern, callable $handler, array $middleware = []): void
    {
        $this->add('GET', $pattern, $handler, $middleware);
    }

    /** @param list<callable> $middleware */
    public function post(string $pattern, callable $handler, array $middleware = []): void
    {
        $this->add('POST', $pattern, $handler, $middleware);
    }

    /** @param list<callable> $middleware */
    public function add(string $method, string $pattern, callable $handler, array $middleware = []): void
    {
        $normalized = $pattern === '/' ? '/' : '/' . trim($pattern, '/');
        $paramNames = [];
        $regex = preg_replace_callback('/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/', static function (array $m) use (&$paramNames): string {
            $paramNames[] = $m[1];
            return '([^/]+)';
        }, $normalized);

        $this->routes[] = [
            'method' => strtoupper($method),
            'pattern' => $normalized,
            'regex' => '#^' . $regex . '$#',
            'paramNames' => $paramNames,
            'handler' => $handler,
            'middleware' => $middleware,
        ];
    }

    public function dispatch(Request $request): Response
    {
        $method = $request->method();
        if ($method === 'HEAD') {
            $method = 'GET';
        }
        $path = $request->path();

        foreach ($this->routes as $route) {
            if ($route['method'] !== $method) {
                continue;
            }
            if (preg_match($route['regex'], $path, $matches) === 1) {
                array_shift($matches);
                $params = [];
                foreach ($route['paramNames'] as $idx => $name) {
                    $params[$name] = rawurldecode($matches[$idx] ?? '');
                }

                foreach ($route['middleware'] as $mw) {
                    $mwResult = $mw($request, $params);
                    if ($mwResult instanceof Response) {
                        return $mwResult;
                    }
                }

                return ($route['handler'])($request, $params);
            }
        }

        throw new NotFoundException('The requested page or endpoint does not exist.');
    }
}
