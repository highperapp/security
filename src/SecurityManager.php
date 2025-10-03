<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Security;

use HighPerApp\HighPer\Security\Authentication\AuthenticationManager;
use HighPerApp\HighPer\Security\Authorization\AuthorizationManager;
use HighPerApp\HighPer\Security\Firewall\FirewallManager;
use HighPerApp\HighPer\Security\Threats\ThreatDetector;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

class SecurityManager
{
    private AuthenticationManager $authManager;
    private AuthorizationManager $authzManager;
    private FirewallManager $firewallManager;
    private ThreatDetector $threatDetector;
    private LoggerInterface $logger;
    private array $config;
    private array $stats = [
        'auth_attempts' => 0,
        'auth_successes' => 0,
        'auth_failures' => 0,
        'blocked_requests' => 0,
        'threats_detected' => 0
    ];
    
    public function __construct(array $config = [], ?LoggerInterface $logger = null)
    {
        $this->config = array_merge([
            'rate_limiting' => true,
            'threat_detection' => true,
            'session_security' => true,
            'csrf_protection' => true,
            'xss_protection' => true,
            'sql_injection_protection' => true
        ], $config);
        
        $this->logger = $logger ?? new NullLogger();
        
        $this->initializeManagers();
    }
    
    private function initializeManagers(): void
    {
        $this->authManager = new AuthenticationManager($this->config['auth'] ?? [], $this->logger);
        $this->authzManager = new AuthorizationManager($this->config['authz'] ?? [], $this->logger);
        $this->firewallManager = new FirewallManager($this->config['firewall'] ?? [], $this->logger);
        $this->threatDetector = new ThreatDetector($this->config['threats'] ?? [], $this->logger);
    }
    
    public function authenticate(string $token): ?array
    {
        $this->stats['auth_attempts']++;
        
        try {
            $user = $this->authManager->authenticate($token);
            
            if ($user) {
                $this->stats['auth_successes']++;
                $this->logger->info('Authentication successful', ['user_id' => $user['id']]);
            } else {
                $this->stats['auth_failures']++;
                $this->logger->warning('Authentication failed', ['token' => substr($token, 0, 10) . '...']);
            }
            
            return $user;
        } catch (\Throwable $e) {
            $this->stats['auth_failures']++;
            $this->logger->error('Authentication error', ['error' => $e->getMessage()]);
            return null;
        }
    }
    
    public function authorize(array $user, string $resource, string $action): bool
    {
        return $this->authzManager->authorize($user, $resource, $action);
    }
    
    public function checkFirewall(string $ip, array $request): bool
    {
        $allowed = $this->firewallManager->checkRequest($ip, $request);
        
        if (!$allowed) {
            $this->stats['blocked_requests']++;
            $this->logger->warning('Request blocked by firewall', ['ip' => $ip, 'request' => $request]);
        }
        
        return $allowed;
    }
    
    public function detectThreats(array $request): array
    {
        $threats = $this->threatDetector->analyze($request);
        
        if (!empty($threats)) {
            $this->stats['threats_detected'] += count($threats);
            $this->logger->alert('Threats detected', ['threats' => $threats, 'request' => $request]);
        }
        
        return $threats;
    }
    
    public function validateCSRF(string $token, string $session): bool
    {
        return $this->authManager->validateCSRF($token, $session);
    }
    
    public function sanitizeInput(mixed $input): mixed
    {
        return $this->threatDetector->sanitize($input);
    }
    
    public function encryptSensitiveData(string $data, string $key): string
    {
        return $this->authManager->encrypt($data, $key);
    }
    
    public function decryptSensitiveData(string $encryptedData, string $key): string
    {
        return $this->authManager->decrypt($encryptedData, $key);
    }
    
    public function getStats(): array
    {
        return array_merge($this->stats, [
            'firewall_stats' => $this->firewallManager->getStats(),
            'threat_stats' => $this->threatDetector->getStats(),
            'auth_stats' => $this->authManager->getStats()
        ]);
    }
    
    public function getSecurityReport(): array
    {
        return [
            'overall_stats' => $this->getStats(),
            'recent_threats' => $this->threatDetector->getRecentThreats(),
            'blocked_ips' => $this->firewallManager->getBlockedIPs(),
            'security_events' => $this->getRecentSecurityEvents()
        ];
    }
    
    private function getRecentSecurityEvents(): array
    {
        // Implementation would retrieve recent security events from logs
        return [];
    }
}
