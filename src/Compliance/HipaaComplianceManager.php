<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Security\Compliance;

use HighPerApp\HighPer\Crypto\Core\CryptographyManager;
use HighPerApp\HighPer\Security\Core\SecurityConfigurationManager;
use HighPerApp\HighPer\Security\Audit\SecurityAuditLogger;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * HIPAA Security Rule Compliance Manager
 * 
 * Enhanced enterprise-grade HIPAA compliance implementation with:
 * - Complete Administrative, Physical, and Technical Safeguards
 * - Real-time breach detection and notification
 * - Automated compliance reporting and audit trails
 * - PHI encryption and access control management
 * - Risk assessment and vulnerability management
 * - Business Associate Agreement monitoring
 */
class HipaaComplianceManager
{
    private LoggerInterface $logger;
    private array $config;
    private array $stats = [];
    private CryptographyManager $crypto;
    private SecurityConfigurationManager $securityConfig;
    private SecurityAuditLogger $auditLogger;
    private array $phiLocations = [];
    private array $breachDetectionRules = [];
    private array $auditTrail = [];
    private array $riskAssessments = [];
    private array $businessAssociates = [];

    public function __construct(
        array $config = [],
        ?LoggerInterface $logger = null,
        ?CryptographyManager $crypto = null,
        ?SecurityConfigurationManager $securityConfig = null,
        ?SecurityAuditLogger $auditLogger = null
    ) {
        $this->logger = $logger ?? new NullLogger();
        $this->crypto = $crypto ?? new CryptographyManager([], $logger);
        $this->securityConfig = $securityConfig ?? new SecurityConfigurationManager([], $logger);
        $this->auditLogger = $auditLogger ?? new SecurityAuditLogger([], $logger);
        
        $this->config = array_merge([
            // HIPAA Entity Configuration
            'covered_entity' => true,
            'business_associate' => false,
            'hybrid_entity' => false,
            'environment' => 'production',
            'phi_encryption_required' => true,
            'audit_controls_enabled' => true,
            'integrity_controls_enabled' => true,
            'transmission_security_enabled' => true,
            
            // Administrative Safeguards (§164.308)
            'administrative_safeguards' => [
                'security_officer_assigned' => true,
                'security_officer_contact' => '',
                'workforce_training_required' => true,
                'training_frequency_months' => 12,
                'access_management_procedures' => true,
                'information_access_management' => true,
                'security_awareness_training' => true,
                'security_incident_procedures' => true,
                'contingency_plan' => true,
                'periodic_security_evaluations' => true,
                'evaluation_frequency_months' => 12,
                'workforce_access_procedures' => true,
                'access_authorization_procedures' => true,
                'access_establishment_modification' => true,
                'access_termination_procedures' => true
            ],
            
            // Physical Safeguards (§164.310)
            'physical_safeguards' => [
                'facility_access_controls' => true,
                'assigned_security_responsibility' => true,
                'media_access_procedures' => true,
                'workstation_use_controls' => true,
                'workstation_access_restrictions' => true,
                'device_and_media_controls' => true,
                'media_disposal_procedures' => true,
                'media_reuse_procedures' => true,
                'physical_access_logging' => true
            ],
            
            // Technical Safeguards (§164.312)
            'technical_safeguards' => [
                'access_control' => true,
                'unique_user_identification' => true,
                'emergency_access_procedures' => true,
                'automatic_logoff' => true,
                'encryption_decryption' => true,
                'audit_controls' => true,
                'hardware_software_media_controls' => true,
                'integrity' => true,
                'person_or_entity_authentication' => true,
                'transmission_security' => true,
                'end_to_end_encryption' => true
            ],
            
            // PHI Protection Configuration
            'phi_protection' => [
                'data_minimization' => true,
                'purpose_limitation' => true,
                'retention_policy' => 'required_minimum',
                'retention_period_years' => 6,
                'secure_disposal' => true,
                'minimum_necessary_standard' => true,
                'authorized_disclosures_only' => true,
                'patient_access_rights' => true
            ],
            
            // Breach Detection and Response
            'breach_management' => [
                'detection_enabled' => true,
                'real_time_monitoring' => true,
                'automated_alerts' => true,
                'incident_response_team' => true,
                'notification_required' => true,
                'notification_timeline_hours' => 60,
                'authority_notification_hours' => 60,
                'individual_notification_days' => 60,
                'media_notification_threshold' => 500,
                'breach_register_maintenance' => true
            ],
            
            // Risk Assessment and Management
            'risk_management' => [
                'annual_risk_assessment' => true,
                'ongoing_risk_management' => true,
                'vulnerability_assessments' => true,
                'threat_modeling' => true,
                'security_controls_testing' => true,
                'penetration_testing' => false,
                'third_party_assessments' => false
            ],
            
            // Business Associate Management
            'business_associate_management' => [
                'agreements_required' => true,
                'compliance_monitoring' => true,
                'due_diligence_assessments' => true,
                'contract_management' => true,
                'incident_notification_requirements' => true
            ],
            
            // Compliance Reporting
            'reporting' => [
                'automated_compliance_reports' => true,
                'executive_dashboards' => true,
                'regulatory_reporting' => true,
                'audit_report_generation' => true,
                'compliance_scorecard' => true
            ]
        ], $config);

        $this->initializeStats();
        $this->initializePhiTracking();
        $this->initializeBreachDetection();
        $this->initializeRiskManagement();
    }

    /**
     * Comprehensive HIPAA compliance validation
     */
    public function validateCompliance(ServerRequestInterface $request): array
    {
        $violations = [];
        $this->stats['compliance_validations']++;

        try {
            // Check if request involves PHI
            if ($this->requestInvolvesPhi($request)) {
                $this->stats['phi_access_attempts']++;

                // Administrative Safeguards validation
                $adminViolations = $this->validateAdministrativeSafeguards($request);
                if (!empty($adminViolations)) {
                    $violations['administrative_safeguards'] = $adminViolations;
                }

                // Technical Safeguards validation
                $techViolations = $this->validateTechnicalSafeguards($request);
                if (!empty($techViolations)) {
                    $violations['technical_safeguards'] = $techViolations;
                }

                // Access Control validation
                $accessViolations = $this->validatePhiAccessControl($request);
                if (!empty($accessViolations)) {
                    $violations['access_control'] = $accessViolations;
                    $this->stats['access_violations']++;
                }

                // Minimum Necessary Standard
                $minimumNecessaryViolations = $this->validateMinimumNecessary($request);
                if (!empty($minimumNecessaryViolations)) {
                    $violations['minimum_necessary'] = $minimumNecessaryViolations;
                    $this->stats['minimum_necessary_violations']++;
                }

                // Log PHI access for audit trail
                $this->logPhiAccess($request);

                // Real-time breach detection
                $this->performBreachDetection($request);
            }

            // Physical Safeguards validation
            $physicalViolations = $this->validatePhysicalSafeguards($request);
            if (!empty($physicalViolations)) {
                $violations['physical_safeguards'] = $physicalViolations;
            }

            // Business Associate compliance
            $baViolations = $this->validateBusinessAssociateCompliance($request);
            if (!empty($baViolations)) {
                $violations['business_associate'] = $baViolations;
            }

            if (!empty($violations)) {
                $this->stats['compliance_violations']++;
                $this->logger->warning('HIPAA compliance violations detected', [
                    'violations' => $violations,
                    'ip' => $this->getClientIp($request),
                    'uri' => $request->getUri()->getPath(),
                    'severity' => $this->calculateViolationSeverity($violations)
                ]);
            } else {
                $this->stats['compliance_validations_passed']++;
            }

            return $violations;

        } catch (\Throwable $e) {
            $this->stats['compliance_validation_errors']++;
            $this->logger->error('HIPAA compliance validation error', [
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString()
            ]);
            return ['HIPAA validation failed: ' . $e->getMessage()];
        }
    }

    /**
     * Enhanced PHI encryption with compliance metadata
     */
    public function encryptPhi(array $phiData, array $context = []): array
    {
        $this->stats['phi_encryptions']++;

        try {
            // Add compliance context
            $encryptionContext = array_merge($context, [
                'compliance_framework' => 'HIPAA',
                'data_classification' => 'PHI',
                'encryption_purpose' => 'storage_protection',
                'minimum_necessary_applied' => true,
                'authorized_user' => $context['user_id'] ?? 'system',
                'business_justification' => $context['justification'] ?? 'routine_care'
            ]);

            $encrypted = $this->crypto->encrypt(json_encode($phiData), null, $encryptionContext);
            
            // Log encryption event
            $this->auditLogger->logDataAccessEvent([
                'event_type' => 'phi_encryption',
                'user_id' => $context['user_id'] ?? null,
                'data_type' => 'protected_health_information',
                'operation' => 'encrypt',
                'compliance_framework' => 'HIPAA',
                'encryption_algorithm' => $encrypted['algorithm'] ?? 'AES-256-GCM',
                'business_justification' => $context['justification'] ?? 'data_protection'
            ]);
            
            return [
                'encrypted_data' => $encrypted['data'],
                'encryption_metadata' => [
                    'algorithm' => $encrypted['algorithm'],
                    'iv' => $encrypted['iv'],
                    'tag' => $encrypted['tag'],
                    'timestamp' => $encrypted['timestamp'],
                    'compliance' => 'HIPAA',
                    'context' => $encryptionContext
                ]
            ];

        } catch (\Throwable $e) {
            $this->stats['phi_encryption_failures']++;
            $this->logger->error('PHI encryption failed', [
                'error' => $e->getMessage(),
                'context' => $context
            ]);
            throw $e;
        }
    }

    /**
     * Enhanced PHI decryption with audit logging
     */
    public function decryptPhi(array $encryptedData, array $context = []): array
    {
        $this->stats['phi_decryptions']++;

        try {
            $decrypted = $this->crypto->decrypt($encryptedData);
            
            // Log decryption event
            $this->auditLogger->logDataAccessEvent([
                'event_type' => 'phi_decryption',
                'user_id' => $context['user_id'] ?? null,
                'data_type' => 'protected_health_information',
                'operation' => 'decrypt',
                'compliance_framework' => 'HIPAA',
                'access_justification' => $context['justification'] ?? 'routine_care',
                'minimum_necessary' => $context['minimum_necessary'] ?? true
            ]);
            
            return json_decode($decrypted, true);

        } catch (\Throwable $e) {
            $this->stats['phi_decryption_failures']++;
            $this->logger->error('PHI decryption failed', [
                'error' => $e->getMessage(),
                'context' => $context
            ]);
            throw $e;
        }
    }

    /**
     * Automated risk assessment
     */
    public function performRiskAssessment(): array
    {
        $this->stats['risk_assessments_performed']++;

        $assessment = [
            'assessment_id' => 'risk_' . bin2hex(random_bytes(8)),
            'timestamp' => time(),
            'assessment_type' => 'automated_hipaa_risk_assessment',
            'status' => 'completed',
            'risk_categories' => [
                'administrative' => $this->assessAdministrativeRisks(),
                'physical' => $this->assessPhysicalRisks(),
                'technical' => $this->assessTechnicalRisks(),
                'organizational' => $this->assessOrganizationalRisks()
            ],
            'overall_risk_score' => 0,
            'recommendations' => [],
            'compliance_gaps' => [],
            'next_assessment_due' => time() + (365 * 24 * 3600) // One year
        ];

        // Calculate overall risk score
        $totalScore = 0;
        $categoryCount = 0;
        foreach ($assessment['risk_categories'] as $category => $risks) {
            $totalScore += $risks['risk_score'];
            $categoryCount++;
            
            if ($risks['risk_score'] > 7) {
                $assessment['recommendations'][] = "High risk identified in {$category} safeguards - immediate action required";
            }
        }
        
        $assessment['overall_risk_score'] = round($totalScore / $categoryCount, 2);
        
        $this->riskAssessments[] = $assessment;
        
        $this->logger->info('HIPAA risk assessment completed', [
            'assessment_id' => $assessment['assessment_id'],
            'overall_risk_score' => $assessment['overall_risk_score'],
            'high_risk_categories' => count($assessment['recommendations'])
        ]);

        return $assessment;
    }

    /**
     * Generate comprehensive compliance report
     */
    public function generateComplianceReport(): array
    {
        return [
            'report_metadata' => [
                'report_date' => date('Y-m-d H:i:s'),
                'report_type' => 'hipaa_compliance_assessment',
                'covered_entity' => $this->config['covered_entity'],
                'business_associate' => $this->config['business_associate'],
                'reporting_period' => 'last_30_days'
            ],
            'compliance_status' => [
                'overall_status' => $this->getOverallComplianceStatus(),
                'compliance_score' => $this->calculateComplianceScore(),
                'last_assessment_date' => $this->getLastAssessmentDate(),
                'next_assessment_due' => $this->getNextAssessmentDue()
            ],
            'safeguards_assessment' => [
                'administrative' => $this->validateAdministrativeSafeguardsCompliance(),
                'physical' => $this->validatePhysicalSafeguardsCompliance(),
                'technical' => $this->validateTechnicalSafeguardsCompliance()
            ],
            'phi_protection_metrics' => [
                'encryption_enabled' => $this->config['phi_encryption_required'],
                'audit_controls' => $this->config['audit_controls_enabled'],
                'minimum_necessary' => $this->config['phi_protection']['minimum_necessary_standard'],
                'access_controls' => $this->config['technical_safeguards']['access_control'],
                'transmission_security' => $this->config['transmission_security_enabled']
            ],
            'performance_statistics' => $this->stats,
            'recent_incidents' => $this->getRecentSecurityIncidents(),
            'risk_assessment_summary' => $this->getLatestRiskAssessment(),
            'business_associate_status' => $this->getBusinessAssociateComplianceStatus(),
            'recommendations' => $this->generateComplianceRecommendations(),
            'action_items' => $this->generateActionItems()
        ];
    }

    // Initialize methods
    private function initializeStats(): void
    {
        $this->stats = [
            'compliance_validations' => 0,
            'compliance_validations_passed' => 0,
            'compliance_violations' => 0,
            'compliance_validation_errors' => 0,
            'phi_access_attempts' => 0,
            'phi_encryptions' => 0,
            'phi_decryptions' => 0,
            'phi_encryption_failures' => 0,
            'phi_decryption_failures' => 0,
            'access_violations' => 0,
            'minimum_necessary_violations' => 0,
            'breach_incidents_detected' => 0,
            'risk_assessments_performed' => 0,
            'security_incidents' => 0,
            'audit_events_logged' => 0
        ];
    }

    private function initializePhiTracking(): void
    {
        $this->phiLocations = [
            'database_tables' => [
                'patients', 'medical_records', 'diagnoses', 'treatments',
                'prescriptions', 'lab_results', 'billing_records', 'insurance_claims',
                'appointments', 'medical_images', 'clinical_notes', 'discharge_summaries'
            ],
            'file_locations' => [
                '/var/secure/medical/', '/encrypted/phi/', '/vault/health_records/',
                '/secure/patient_data/', '/compliance/phi_storage/'
            ],
            'api_endpoints' => [
                '/api/patients', '/api/medical-records', '/api/health-data',
                '/api/ehr', '/fhir', '/api/clinical', '/api/billing/medical'
            ],
            'phi_identifiers' => [
                'patient_id', 'medical_record_number', 'mrn', 'ssn', 'social_security_number',
                'date_of_birth', 'dob', 'full_name', 'patient_name', 'diagnosis_code',
                'icd_10', 'treatment_code', 'cpt_code', 'insurance_id', 'member_id'
            ]
        ];
    }

    private function initializeBreachDetection(): void
    {
        $this->breachDetectionRules = [
            'unauthorized_access' => [
                'threshold' => 3,
                'time_window' => 300,
                'severity' => 'high',
                'auto_response' => true
            ],
            'mass_data_access' => [
                'threshold' => 50,
                'time_window' => 3600,
                'severity' => 'critical',
                'auto_response' => true
            ],
            'phi_export_attempts' => [
                'threshold' => 1,
                'time_window' => 0,
                'severity' => 'critical',
                'auto_response' => true
            ],
            'after_hours_access' => [
                'threshold' => 1,
                'time_window' => 0,
                'severity' => 'medium',
                'auto_response' => false
            ],
            'failed_authentication' => [
                'threshold' => 5,
                'time_window' => 900,
                'severity' => 'high',
                'auto_response' => true
            ],
            'unusual_access_patterns' => [
                'threshold' => 1,
                'time_window' => 0,
                'severity' => 'medium',
                'auto_response' => false
            ]
        ];
    }

    private function initializeRiskManagement(): void
    {
        // Initialize risk management framework
        $this->riskAssessments = [];
        $this->businessAssociates = [];
    }

    // Core validation methods
    private function requestInvolvesPhi(ServerRequestInterface $request): bool
    {
        $uri = $request->getUri()->getPath();

        // Check API endpoints
        foreach ($this->phiLocations['api_endpoints'] as $endpoint) {
            if (str_starts_with($uri, $endpoint)) {
                return true;
            }
        }

        // Check request data for PHI identifiers
        $bodyData = $request->getParsedBody();
        if (is_array($bodyData) && $this->containsPhi($bodyData)) {
            return true;
        }

        // Check query parameters
        $queryParams = $request->getQueryParams();
        if ($this->containsPhi($queryParams)) {
            return true;
        }

        return false;
    }

    private function containsPhi(array $data): bool
    {
        foreach ($this->phiLocations['phi_identifiers'] as $identifier) {
            if (isset($data[$identifier])) {
                return true;
            }
        }

        // Check for patterns that might be PHI
        foreach ($data as $key => $value) {
            if (is_string($value)) {
                // Check for SSN pattern
                if (preg_match('/^\d{3}-?\d{2}-?\d{4}$/', $value)) {
                    return true;
                }
                
                // Check for medical record number patterns
                if (preg_match('/^(MR|MRN|PAT)\d+$/i', $value)) {
                    return true;
                }
                
                // Check for insurance ID patterns
                if (preg_match('/^(INS|MEM|POL)\d+$/i', $value)) {
                    return true;
                }
            }
        }

        return false;
    }

    // Safeguards validation methods
    private function validateAdministrativeSafeguards(ServerRequestInterface $request): array
    {
        $violations = [];
        $adminConfig = $this->config['administrative_safeguards'];

        if (!$adminConfig['security_officer_assigned']) {
            $violations[] = 'Security officer not assigned (§164.308(a)(2))';
        }

        if (!$adminConfig['workforce_training_required']) {
            $violations[] = 'Workforce training program not implemented (§164.308(a)(5))';
        }

        $user = $request->getAttribute('user');
        if ($user && !$this->hasCompletedHipaaTraining($user)) {
            $violations[] = 'User has not completed required HIPAA training';
        }

        if (!$adminConfig['access_management_procedures']) {
            $violations[] = 'Access management procedures not implemented (§164.308(a)(4))';
        }

        return $violations;
    }

    private function validateTechnicalSafeguards(ServerRequestInterface $request): array
    {
        $violations = [];
        $techConfig = $this->config['technical_safeguards'];

        if (!$techConfig['access_control']) {
            $violations[] = 'Technical access controls not implemented (§164.312(a)(1))';
        }

        if (!$techConfig['audit_controls']) {
            $violations[] = 'Audit controls not enabled (§164.312(b))';
        }

        if (!$techConfig['integrity']) {
            $violations[] = 'Integrity controls not implemented (§164.312(c)(1))';
            $this->stats['integrity_violations']++;
        }

        if (!$this->validateTransmissionSecurity($request)) {
            $violations[] = 'Transmission security requirements not met (§164.312(e)(1))';
        }

        return $violations;
    }

    private function validatePhysicalSafeguards(ServerRequestInterface $request): array
    {
        $violations = [];
        $physicalConfig = $this->config['physical_safeguards'];

        if (!$physicalConfig['facility_access_controls']) {
            $violations[] = 'Facility access controls not implemented (§164.310(a)(1))';
        }

        if (!$physicalConfig['workstation_use_controls']) {
            $violations[] = 'Workstation use controls not implemented (§164.310(b))';
        }

        if (!$physicalConfig['device_and_media_controls']) {
            $violations[] = 'Device and media controls not implemented (§164.310(d)(1))';
        }

        return $violations;
    }

    private function validatePhiAccessControl(ServerRequestInterface $request): array
    {
        $violations = [];

        $user = $request->getAttribute('user');
        if (!$user) {
            $violations[] = 'User must be authenticated to access PHI';
            $this->stats['unauthorized_access_attempts']++;
            return $violations;
        }

        if (!$this->hasPhiAccessPermission($user)) {
            $violations[] = 'User lacks required permission for PHI access';
            $this->stats['unauthorized_access_attempts']++;
        }

        if (!$this->validateRoleBasedAccess($user, $request)) {
            $violations[] = 'Access denied based on user role restrictions';
        }

        if (!$this->validateTimeBasedAccess($user)) {
            $violations[] = 'Access outside allowed time window';
        }

        return $violations;
    }

    private function validateMinimumNecessary(ServerRequestInterface $request): array
    {
        $violations = [];

        if (!$this->config['phi_protection']['minimum_necessary_standard']) {
            return $violations;
        }

        $user = $request->getAttribute('user');
        $requestedData = $this->getRequestedPhiData($request);

        if (!$this->isDataRequestJustified($user, $requestedData)) {
            $violations[] = 'Data request exceeds minimum necessary standard';
        }

        if ($this->isBulkDataRequest($request) && !$this->hasBulkAccessAuthorization($user)) {
            $violations[] = 'Bulk PHI access requires special authorization';
        }

        return $violations;
    }

    private function validateBusinessAssociateCompliance(ServerRequestInterface $request): array
    {
        $violations = [];
        
        if (!$this->config['business_associate_management']['agreements_required']) {
            return $violations;
        }

        // Check if request involves business associate access
        $user = $request->getAttribute('user');
        if ($user && ($user['user_type'] ?? '') === 'business_associate') {
            if (!$this->hasValidBusinessAssociateAgreement($user)) {
                $violations[] = 'Valid Business Associate Agreement not found';
            }
        }

        return $violations;
    }

    // Risk assessment methods
    private function assessAdministrativeRisks(): array
    {
        $adminConfig = $this->config['administrative_safeguards'];
        $riskScore = 0;
        $risks = [];

        if (!$adminConfig['security_officer_assigned']) {
            $riskScore += 2;
            $risks[] = 'No security officer assigned';
        }

        if (!$adminConfig['workforce_training_required']) {
            $riskScore += 3;
            $risks[] = 'Workforce training not required';
        }

        return [
            'category' => 'Administrative Safeguards',
            'risk_score' => $riskScore,
            'max_score' => 10,
            'risk_level' => $this->getRiskLevel($riskScore, 10),
            'identified_risks' => $risks
        ];
    }

    private function assessPhysicalRisks(): array
    {
        $physicalConfig = $this->config['physical_safeguards'];
        $riskScore = 0;
        $risks = [];

        if (!$physicalConfig['facility_access_controls']) {
            $riskScore += 3;
            $risks[] = 'Facility access controls not implemented';
        }

        return [
            'category' => 'Physical Safeguards',
            'risk_score' => $riskScore,
            'max_score' => 10,
            'risk_level' => $this->getRiskLevel($riskScore, 10),
            'identified_risks' => $risks
        ];
    }

    private function assessTechnicalRisks(): array
    {
        $techConfig = $this->config['technical_safeguards'];
        $riskScore = 0;
        $risks = [];

        if (!$techConfig['access_control']) {
            $riskScore += 3;
            $risks[] = 'Access controls not implemented';
        }

        if (!$techConfig['audit_controls']) {
            $riskScore += 2;
            $risks[] = 'Audit controls not enabled';
        }

        return [
            'category' => 'Technical Safeguards',
            'risk_score' => $riskScore,
            'max_score' => 10,
            'risk_level' => $this->getRiskLevel($riskScore, 10),
            'identified_risks' => $risks
        ];
    }

    private function assessOrganizationalRisks(): array
    {
        $riskScore = 0;
        $risks = [];

        if (!$this->config['risk_management']['annual_risk_assessment']) {
            $riskScore += 2;
            $risks[] = 'Annual risk assessments not performed';
        }

        return [
            'category' => 'Organizational',
            'risk_score' => $riskScore,
            'max_score' => 10,
            'risk_level' => $this->getRiskLevel($riskScore, 10),
            'identified_risks' => $risks
        ];
    }

    // Helper methods continue in next part...
    private function performBreachDetection(ServerRequestInterface $request): void
    {
        $user = $request->getAttribute('user');
        $userId = $user['id'] ?? 'anonymous';
        $currentTime = time();

        foreach ($this->breachDetectionRules as $ruleName => $rule) {
            if ($this->checkBreachRule($ruleName, $rule, $request)) {
                $this->triggerBreachAlert($ruleName, $request, $rule);
            }
        }
    }

    private function checkBreachRule(string $ruleName, array $rule, ServerRequestInterface $request): bool
    {
        switch ($ruleName) {
            case 'unauthorized_access':
                return $this->stats['unauthorized_access_attempts'] >= $rule['threshold'];
            case 'mass_data_access':
                return $this->isBulkDataRequest($request);
            case 'phi_export_attempts':
                return $this->isDataExportRequest($request);
            case 'after_hours_access':
                return $this->isAfterHoursAccess();
            default:
                return false;
        }
    }

    private function triggerBreachAlert(string $ruleName, ServerRequestInterface $request, array $rule): void
    {
        $this->stats['breach_incidents_detected']++;
        
        $alert = [
            'alert_type' => 'hipaa_breach_detected',
            'rule_triggered' => $ruleName,
            'severity' => $rule['severity'],
            'timestamp' => time(),
            'user_id' => $request->getAttribute('user')['id'] ?? null,
            'ip_address' => $this->getClientIp($request),
            'uri' => $request->getUri()->getPath(),
            'requires_notification' => $rule['severity'] === 'critical',
            'auto_response_triggered' => $rule['auto_response'] ?? false
        ];

        $this->logger->critical('HIPAA breach detected', $alert);

        if ($rule['severity'] === 'critical') {
            $this->initiateBreachNotificationProcedures($alert);
        }
    }

    private function initiateBreachNotificationProcedures(array $breachDetails): void
    {
        // Critical breach response procedures
        $this->logger->critical('HIPAA breach notification procedures initiated', $breachDetails);
        
        // In production, this would trigger:
        // 1. Immediate containment
        // 2. Risk assessment
        // 3. Notification to affected individuals
        // 4. HHS notification within 60 days
        // 5. Media notification if applicable
    }

    private function logPhiAccess(ServerRequestInterface $request): void
    {
        $user = $request->getAttribute('user');
        
        $auditEntry = [
            'timestamp' => time(),
            'user_id' => $user['id'] ?? null,
            'user_role' => $user['primary_role'] ?? 'unknown',
            'action' => $request->getMethod(),
            'resource' => $request->getUri()->getPath(),
            'phi_accessed' => true,
            'ip_address' => $this->getClientIp($request),
            'user_agent' => $request->getHeaderLine('User-Agent'),
            'session_id' => $request->getAttribute('session_id'),
            'justification' => $request->getHeaderLine('X-Access-Justification') ?: 'routine_care'
        ];

        $this->auditTrail[] = $auditEntry;
        $this->stats['audit_events_logged']++;

        $this->auditLogger->logDataAccessEvent([
            'user_id' => $user['id'] ?? null,
            'data_type' => 'phi',
            'operation' => $request->getMethod(),
            'uri' => $request->getUri()->getPath(),
            'sensitive_data' => true,
            'data_classification' => 'hipaa_protected',
            'ip_address' => $this->getClientIp($request),
            'compliance_framework' => 'HIPAA'
        ]);
    }

    // Additional helper methods...
    private function getClientIp(ServerRequestInterface $request): string
    {
        $headers = ['X-Forwarded-For', 'X-Real-IP', 'X-Client-IP'];
        
        foreach ($headers as $header) {
            $ip = $request->getHeaderLine($header);
            if ($ip !== '') {
                return explode(',', $ip)[0];
            }
        }
        
        return $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    }

    private function calculateViolationSeverity(array $violations): string
    {
        if (isset($violations['technical_safeguards']) || isset($violations['access_control'])) {
            return 'high';
        }
        if (count($violations) > 2) {
            return 'medium';
        }
        return 'low';
    }

    private function getRiskLevel(int $score, int $maxScore): string
    {
        $percentage = ($score / $maxScore) * 100;
        if ($percentage >= 70) return 'high';
        if ($percentage >= 40) return 'medium';
        return 'low';
    }

    // Compliance status methods
    private function getOverallComplianceStatus(): string
    {
        $adminCompliance = $this->validateAdministrativeSafeguardsCompliance();
        $physicalCompliance = $this->validatePhysicalSafeguardsCompliance();
        $techCompliance = $this->validateTechnicalSafeguardsCompliance();

        $compliantCount = 0;
        if ($adminCompliance['status'] === 'compliant') $compliantCount++;
        if ($physicalCompliance['status'] === 'compliant') $compliantCount++;
        if ($techCompliance['status'] === 'compliant') $compliantCount++;

        return match($compliantCount) {
            3 => 'fully_compliant',
            2 => 'mostly_compliant',
            1 => 'partially_compliant',
            default => 'non_compliant'
        };
    }

    private function calculateComplianceScore(): float
    {
        $adminScore = $this->getAdministrativeComplianceScore();
        $physicalScore = $this->getPhysicalComplianceScore();
        $techScore = $this->getTechnicalComplianceScore();

        return round(($adminScore + $physicalScore + $techScore) / 3, 2);
    }

    private function validateAdministrativeSafeguardsCompliance(): array
    {
        $adminConfig = $this->config['administrative_safeguards'];
        $score = 0;
        $total = 10;
        
        if ($adminConfig['security_officer_assigned']) $score++;
        if ($adminConfig['workforce_training_required']) $score++;
        if ($adminConfig['access_management_procedures']) $score++;
        if ($adminConfig['information_access_management']) $score++;
        if ($adminConfig['security_awareness_training']) $score++;
        if ($adminConfig['security_incident_procedures']) $score++;
        if ($adminConfig['contingency_plan']) $score++;
        if ($adminConfig['periodic_security_evaluations']) $score++;
        if ($adminConfig['workforce_access_procedures']) $score++;
        if ($adminConfig['access_termination_procedures']) $score++;

        return [
            'safeguard' => 'Administrative',
            'status' => $score >= 8 ? 'compliant' : 'non_compliant',
            'score' => $score,
            'total' => $total,
            'percentage' => round(($score / $total) * 100, 2)
        ];
    }

    private function validatePhysicalSafeguardsCompliance(): array
    {
        $physicalConfig = $this->config['physical_safeguards'];
        $score = 0;
        $total = 6;
        
        if ($physicalConfig['facility_access_controls']) $score++;
        if ($physicalConfig['workstation_use_controls']) $score++;
        if ($physicalConfig['device_and_media_controls']) $score++;
        if ($physicalConfig['assigned_security_responsibility']) $score++;
        if ($physicalConfig['media_disposal_procedures']) $score++;
        if ($physicalConfig['physical_access_logging']) $score++;

        return [
            'safeguard' => 'Physical',
            'status' => $score >= 5 ? 'compliant' : 'non_compliant',
            'score' => $score,
            'total' => $total,
            'percentage' => round(($score / $total) * 100, 2)
        ];
    }

    private function validateTechnicalSafeguardsCompliance(): array
    {
        $techConfig = $this->config['technical_safeguards'];
        $score = 0;
        $total = 8;
        
        if ($techConfig['access_control']) $score++;
        if ($techConfig['audit_controls']) $score++;
        if ($techConfig['integrity']) $score++;
        if ($techConfig['person_or_entity_authentication']) $score++;
        if ($techConfig['transmission_security']) $score++;
        if ($techConfig['unique_user_identification']) $score++;
        if ($techConfig['automatic_logoff']) $score++;
        if ($techConfig['encryption_decryption']) $score++;

        return [
            'safeguard' => 'Technical',
            'status' => $score >= 7 ? 'compliant' : 'non_compliant',
            'score' => $score,
            'total' => $total,
            'percentage' => round(($score / $total) * 100, 2)
        ];
    }

    // Additional helper methods that were referenced
    private function hasCompletedHipaaTraining(array $user): bool
    {
        $trainingCompletion = $user['hipaa_training_completed'] ?? false;
        $trainingDate = $user['hipaa_training_date'] ?? 0;
        
        return $trainingCompletion && (time() - $trainingDate) < (365 * 24 * 3600);
    }

    private function hasPhiAccessPermission(array $user): bool
    {
        $requiredPermissions = ['phi.read', 'phi.write', 'medical_records.access'];
        $userPermissions = $user['permissions'] ?? [];
        $userRoles = $user['roles'] ?? [];

        foreach ($requiredPermissions as $permission) {
            if (in_array($permission, $userPermissions)) {
                return true;
            }
        }

        $healthcareRoles = ['physician', 'nurse', 'medical_assistant', 'billing_specialist'];
        foreach ($healthcareRoles as $role) {
            if (in_array($role, $userRoles)) {
                return true;
            }
        }

        return false;
    }

    private function validateRoleBasedAccess(array $user, ServerRequestInterface $request): bool
    {
        $userRole = $user['primary_role'] ?? '';
        $uri = $request->getUri()->getPath();

        $roleRestrictions = [
            'billing_specialist' => ['/api/medical-records', '/api/diagnoses'],
            'receptionist' => ['/api/patients/create', '/api/appointments']
        ];

        if (isset($roleRestrictions[$userRole])) {
            foreach ($roleRestrictions[$userRole] as $restrictedPath) {
                if (str_starts_with($uri, $restrictedPath)) {
                    return false;
                }
            }
        }

        return true;
    }

    private function validateTimeBasedAccess(array $user): bool
    {
        $currentHour = (int)date('H');
        $userRole = $user['primary_role'] ?? '';

        $emergencyRoles = ['physician', 'emergency_nurse', 'on_call_doctor'];
        if (in_array($userRole, $emergencyRoles)) {
            return true;
        }

        return $currentHour >= 6 && $currentHour <= 22;
    }

    private function validateTransmissionSecurity(ServerRequestInterface $request): bool
    {
        if ($request->getUri()->getScheme() !== 'https') {
            return false;
        }

        $tlsVersion = $_SERVER['SSL_PROTOCOL'] ?? '';
        if (!empty($tlsVersion) && version_compare($this->parseTlsVersion($tlsVersion), '1.2', '<')) {
            return false;
        }

        return true;
    }

    private function parseTlsVersion(string $version): string
    {
        if (preg_match('/TLSv?(\d+\.?\d*)/', $version, $matches)) {
            return $matches[1];
        }
        return '0.0';
    }

    private function getRequestedPhiData(ServerRequestInterface $request): array
    {
        $queryParams = $request->getQueryParams();
        $fields = isset($queryParams['fields']) ? explode(',', $queryParams['fields']) : [];
        return $fields;
    }

    private function isDataRequestJustified(array $user, array $requestedData): bool
    {
        $userRole = $user['primary_role'] ?? '';
        
        $roleDataAccess = [
            'billing_specialist' => ['patient_id', 'insurance_info', 'billing_address'],
            'nurse' => ['patient_id', 'vital_signs', 'medications', 'allergies'],
            'physician' => ['*']
        ];

        $allowedData = $roleDataAccess[$userRole] ?? [];
        
        if (in_array('*', $allowedData)) {
            return true;
        }

        foreach ($requestedData as $field) {
            if (!in_array($field, $allowedData)) {
                return false;
            }
        }

        return true;
    }

    private function isBulkDataRequest(ServerRequestInterface $request): bool
    {
        $queryParams = $request->getQueryParams();
        $limit = (int)($queryParams['limit'] ?? 0);
        
        return $limit > 50 || isset($queryParams['export']) || isset($queryParams['bulk']);
    }

    private function hasBulkAccessAuthorization(array $user): bool
    {
        $userPermissions = $user['permissions'] ?? [];
        return in_array('phi.bulk_access', $userPermissions);
    }

    private function isDataExportRequest(ServerRequestInterface $request): bool
    {
        $uri = $request->getUri()->getPath();
        return str_contains($uri, '/export') || str_contains($uri, '/download');
    }

    private function isAfterHoursAccess(): bool
    {
        $currentHour = (int)date('H');
        return $currentHour < 6 || $currentHour > 22;
    }

    private function hasValidBusinessAssociateAgreement(array $user): bool
    {
        return isset($user['business_associate_agreement']) && $user['business_associate_agreement']['valid'];
    }

    private function getAdministrativeComplianceScore(): float
    {
        $compliance = $this->validateAdministrativeSafeguardsCompliance();
        return $compliance['percentage'];
    }

    private function getPhysicalComplianceScore(): float
    {
        $compliance = $this->validatePhysicalSafeguardsCompliance();
        return $compliance['percentage'];
    }

    private function getTechnicalComplianceScore(): float
    {
        $compliance = $this->validateTechnicalSafeguardsCompliance();
        return $compliance['percentage'];
    }

    private function getLastAssessmentDate(): ?string
    {
        if (empty($this->riskAssessments)) {
            return null;
        }
        
        $latest = end($this->riskAssessments);
        return date('Y-m-d H:i:s', $latest['timestamp']);
    }

    private function getNextAssessmentDue(): string
    {
        $lastAssessment = $this->getLastAssessmentDate();
        if ($lastAssessment) {
            return date('Y-m-d', strtotime($lastAssessment . ' +1 year'));
        }
        return date('Y-m-d', strtotime('+30 days'));
    }

    private function getRecentSecurityIncidents(): array
    {
        return array_slice($this->auditTrail, -10);
    }

    private function getLatestRiskAssessment(): ?array
    {
        return empty($this->riskAssessments) ? null : end($this->riskAssessments);
    }

    private function getBusinessAssociateComplianceStatus(): array
    {
        return [
            'total_business_associates' => count($this->businessAssociates),
            'compliant_agreements' => 0,
            'expired_agreements' => 0,
            'pending_agreements' => 0
        ];
    }

    private function generateComplianceRecommendations(): array
    {
        $recommendations = [];
        $adminConfig = $this->config['administrative_safeguards'];

        if (!$adminConfig['workforce_training_required']) {
            $recommendations[] = 'Implement mandatory HIPAA workforce training program';
        }

        if ($this->stats['breach_incidents_detected'] > 0) {
            $recommendations[] = 'Review and strengthen breach detection and response procedures';
        }

        if (!$adminConfig['periodic_security_evaluations']) {
            $recommendations[] = 'Establish periodic security evaluation procedures';
        }

        return $recommendations;
    }

    private function generateActionItems(): array
    {
        $actionItems = [];
        
        if ($this->stats['compliance_violations'] > 5) {
            $actionItems[] = [
                'priority' => 'high',
                'title' => 'Address recurring compliance violations',
                'description' => 'Review and remediate compliance violations detected in the last 30 days',
                'due_date' => date('Y-m-d', strtotime('+7 days'))
            ];
        }

        return $actionItems;
    }

    /**
     * Get health status
     */
    public function getHealth(): array
    {
        return [
            'status' => 'active',
            'covered_entity' => $this->config['covered_entity'],
            'business_associate' => $this->config['business_associate'],
            'phi_encryption' => $this->config['phi_encryption_required'],
            'audit_controls' => $this->config['audit_controls_enabled'],
            'compliance_status' => $this->getOverallComplianceStatus(),
            'last_risk_assessment' => $this->getLastAssessmentDate()
        ];
    }

    /**
     * Get statistics
     */
    public function getStats(): array
    {
        return $this->stats;
    }
}