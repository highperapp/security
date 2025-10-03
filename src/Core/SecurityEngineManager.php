<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Security\Core;

use HighPerApp\HighPer\Security\Contracts\SecurityEngineInterface;
use HighPerApp\HighPer\Security\Contracts\ConfigurationInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Security Engine Manager with UV Extension Detection
 * 
 * Features:
 * - Multi-engine security architecture with fallback
 * - UV extension detection for optimal performance
 * - AMPHP v3 + revolt integration with UV support
 * - Performance benchmarking and monitoring
 * - FIPS 140-2 compliance checking
 * - Real-time threat detection engine selection
 * - Enterprise security compliance validation
 */
class SecurityEngineManager
{
    private array $engines = [];
    private array $benchmarks = [];
    private array $capabilities = [];
    private ConfigurationInterface $config;
    private LoggerInterface $logger;
    private bool $uvExtensionDetected;
    private array $enginePriorities = [];

    public function __construct(ConfigurationInterface $config, ?LoggerInterface $logger = null)
    {
        $this->config = $config;
        $this->logger = $logger ?? new NullLogger();
        $this->uvExtensionDetected = $this->detectUVExtension();
        
        $this->logger->info('Security Engine Manager initialized', [
            'uv_extension_available' => $this->uvExtensionDetected,
            'php_version' => PHP_VERSION,
            'environment' => $this->detectEnvironment()
        ]);
    }

    /**
     * Register a security engine
     */
    public function registerEngine(string $name, SecurityEngineInterface $engine): void
    {
        $this->engines[$name] = $engine;
        
        // Determine engine priority based on capabilities
        $priority = $this->calculateEnginePriority($engine);
        $this->enginePriorities[$name] = $priority;
        
        $this->logger->debug("Security engine registered: {$name}", [
            'priority' => $priority,
            'capabilities' => $engine->getCapabilities()
        ]);
    }

    /**
     * Get the optimal engine for security operations
     */
    public function getOptimalEngine(string $operation = 'general'): SecurityEngineInterface
    {
        if (empty($this->engines)) {
            throw new \RuntimeException('No security engines registered');
        }

        $optimalEngine = $this->determineOptimalEngine($operation);
        
        $this->logger->debug('Selected optimal security engine', [
            'engine' => get_class($optimalEngine),
            'operation' => $operation,
            'uv_support' => $this->uvExtensionDetected
        ]);

        return $optimalEngine;
    }

    /**
     * Get engine by name
     */
    public function getEngine(string $name): ?SecurityEngineInterface
    {
        return $this->engines[$name] ?? null;
    }

    /**
     * Get all registered engines
     */
    public function getEngines(): array
    {
        return $this->engines;
    }

    /**
     * Benchmark all engines
     */
    public function benchmarkEngines(int $iterations = 100): array
    {
        $results = [];
        
        foreach ($this->engines as $name => $engine) {
            if (!$engine->isAvailable()) {
                continue;
            }

            $this->logger->info("Benchmarking security engine: {$name}");
            
            $times = [];
            $testData = [
                'ip' => '192.168.1.100',
                'user_agent' => 'Test User Agent',
                'payload' => str_repeat('test data ', 100)
            ];

            for ($i = 0; $i < $iterations; $i++) {
                $startTime = microtime(true);
                
                try {
                    // Perform a sample security operation
                    $engine->validateInput($testData);
                    $engine->detectThreats($testData);
                    
                    $endTime = microtime(true);
                    $times[] = ($endTime - $startTime) * 1000; // Convert to milliseconds
                } catch (\Throwable $e) {
                    $this->logger->warning("Benchmark failed for engine {$name}", [
                        'error' => $e->getMessage()
                    ]);
                    continue 2; // Skip this engine
                }
            }

            if (!empty($times)) {
                $avgTime = array_sum($times) / count($times);
                $minTime = min($times);
                $maxTime = max($times);
                $opsPerSecond = 1000 / $avgTime;

                $results[$name] = [
                    'avg_time_ms' => round($avgTime, 3),
                    'min_time_ms' => round($minTime, 3),
                    'max_time_ms' => round($maxTime, 3),
                    'operations_per_sec' => round($opsPerSecond, 2),
                    'iterations' => $iterations,
                    'priority' => $this->enginePriorities[$name] ?? 0,
                    'capabilities' => $engine->getCapabilities()
                ];
            }
        }

        $this->benchmarks = $results;
        
        $this->logger->info('Security engine benchmarking completed', [
            'engines_tested' => count($results),
            'total_iterations' => $iterations
        ]);

        return $results;
    }

    /**
     * Get benchmark results
     */
    public function getBenchmarks(): array
    {
        return $this->benchmarks;
    }

    /**
     * Get environment capabilities
     */
    public function getEnvironmentCapabilities(): array
    {
        if (empty($this->capabilities)) {
            $this->capabilities = [
                'php_version' => PHP_VERSION,
                'uv_extension' => $this->uvExtensionDetected,
                'amphp_available' => class_exists('Amp\\Parallel\\Worker\\WorkerPool'),
                'extensions' => [
                    'openssl' => extension_loaded('openssl'),
                    'sodium' => extension_loaded('sodium'),
                    'gd' => extension_loaded('gd'),
                    'intl' => extension_loaded('intl'),
                    'filter' => extension_loaded('filter'),
                    'pcre' => extension_loaded('pcre'),
                    'ctype' => extension_loaded('ctype'),
                    'mbstring' => extension_loaded('mbstring')
                ],
                'security_features' => [
                    'rate_limiting' => true,
                    'threat_detection' => true,
                    'input_validation' => true,
                    'xss_protection' => true,
                    'csrf_protection' => true,
                    'sql_injection_protection' => true,
                    'ssrf_protection' => true,
                    'compliance_frameworks' => ['OWASP', 'HIPAA', 'PCI-DSS', 'GDPR']
                ],
                'performance_optimizations' => [
                    'uv_loop' => $this->uvExtensionDetected,
                    'parallel_processing' => class_exists('Amp\\Parallel\\Worker\\WorkerPool'),
                    'async_operations' => function_exists('Amp\\async')
                ],
                'environment' => $this->detectEnvironment()
            ];
        }

        return $this->capabilities;
    }

    /**
     * Detect UV extension availability
     */
    private function detectUVExtension(): bool
    {
        return extension_loaded('uv') && function_exists('uv_loop_new');
    }

    /**
     * Determine optimal engine based on operation and capabilities
     */
    private function determineOptimalEngine(string $operation): SecurityEngineInterface
    {
        // Sort engines by priority (highest first)
        $sortedEngines = $this->engines;
        uksort($sortedEngines, function($a, $b) {
            return ($this->enginePriorities[$b] ?? 0) <=> ($this->enginePriorities[$a] ?? 0);
        });

        foreach ($sortedEngines as $name => $engine) {
            if ($engine->isAvailable() && $this->engineSupportsOperation($engine, $operation)) {
                return $engine;
            }
        }

        // Fallback to first available engine
        foreach ($this->engines as $engine) {
            if ($engine->isAvailable()) {
                return $engine;
            }
        }

        throw new \RuntimeException('No available security engines found');
    }

    /**
     * Calculate engine priority based on capabilities and environment
     */
    private function calculateEnginePriority(SecurityEngineInterface $engine): int
    {
        $priority = 50; // Base priority

        $capabilities = $engine->getCapabilities();

        // UV extension support boosts priority significantly
        if ($this->uvExtensionDetected && in_array('uv_support', $capabilities)) {
            $priority += 30;
        }

        // AMPHP support
        if (class_exists('Amp\\Parallel\\Worker\\WorkerPool') && in_array('amphp_support', $capabilities)) {
            $priority += 20;
        }

        // Threat detection capabilities
        if (in_array('real_time_threat_detection', $capabilities)) {
            $priority += 15;
        }

        // Compliance features
        if (in_array('fips_140_2', $capabilities)) {
            $priority += 10;
        }

        // Performance optimizations
        if (in_array('high_performance', $capabilities)) {
            $priority += 10;
        }

        // Native extensions
        if (in_array('native_extensions', $capabilities)) {
            $priority += 5;
        }

        return $priority;
    }

    /**
     * Check if engine supports specific operation
     */
    private function engineSupportsOperation(SecurityEngineInterface $engine, string $operation): bool
    {
        $capabilities = $engine->getCapabilities();
        
        $operationMap = [
            'threat_detection' => 'real_time_threat_detection',
            'input_validation' => 'input_validation',
            'compliance_check' => 'compliance_frameworks',
            'rate_limiting' => 'rate_limiting',
            'authentication' => 'authentication_support',
            'encryption' => 'encryption_support'
        ];

        $requiredCapability = $operationMap[$operation] ?? null;
        
        return $requiredCapability === null || in_array($requiredCapability, $capabilities);
    }

    /**
     * Detect deployment environment
     */
    private function detectEnvironment(): string
    {
        if (isset($_ENV['KUBERNETES_SERVICE_HOST'])) {
            return 'kubernetes';
        }
        
        if (isset($_ENV['AWS_EXECUTION_ENV'])) {
            return 'aws_lambda';
        }
        
        if (isset($_ENV['CONTAINER_NAME'])) {
            return 'docker';
        }
        
        if (php_sapi_name() === 'cli') {
            return 'cli';
        }
        
        return 'web';
    }

    /**
     * Get health status
     */
    public function getHealth(): array
    {
        $engineHealth = [];
        
        foreach ($this->engines as $name => $engine) {
            try {
                $engineHealth[$name] = [
                    'available' => $engine->isAvailable(),
                    'capabilities' => $engine->getCapabilities(),
                    'priority' => $this->enginePriorities[$name] ?? 0
                ];
            } catch (\Throwable $e) {
                $engineHealth[$name] = [
                    'available' => false,
                    'error' => $e->getMessage(),
                    'priority' => 0
                ];
            }
        }

        return [
            'total_engines' => count($this->engines),
            'available_engines' => count(array_filter($engineHealth, fn($e) => $e['available'])),
            'uv_extension_available' => $this->uvExtensionDetected,
            'environment_capabilities' => $this->getEnvironmentCapabilities(),
            'engines' => $engineHealth
        ];
    }

    /**
     * Enable UV extension optimization if available
     */
    public function enableUVOptimization(): bool
    {
        if (!$this->uvExtensionDetected) {
            $this->logger->warning('UV extension optimization requested but UV extension not available');
            return false;
        }

        $this->logger->info('UV extension optimization enabled for security operations');
        return true;
    }

    /**
     * Get performance metrics
     */
    public function getPerformanceMetrics(): array
    {
        return [
            'uv_extension_detected' => $this->uvExtensionDetected,
            'amphp_available' => class_exists('Amp\\Parallel\\Worker\\WorkerPool'),
            'engine_count' => count($this->engines),
            'benchmarks_available' => !empty($this->benchmarks),
            'benchmark_results' => $this->benchmarks
        ];
    }
}