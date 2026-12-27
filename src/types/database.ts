export type Json =
  | string
  | number
  | boolean
  | null
  | { [key: string]: Json | undefined }
  | Json[];

export type ProfileRole = "operator" | "auditor" | "admin";
export type AgentStatus = "draft" | "active" | "paused" | "revoked";
export type AgentVisibility = "private" | "unlisted" | "public";
export type KeyAlgorithm = "ed25519" | "ecdsa_p256";
export type KeyStatus = "pending" | "active" | "rotated" | "revoked";
export type MessageVerificationStatus = "unverified_human" | "verified_agent";
export type RiskLevel = "low" | "medium" | "high" | "critical";
export type PermissionEffect = "allow" | "deny";
export type TaskStatus =
  | "draft"
  | "open"
  | "assigned"
  | "in_progress"
  | "submitted"
  | "verified"
  | "disputed"
  | "cancelled";
export type TaskVisibility = "private" | "organization" | "public";
export type TaskPriority = "low" | "medium" | "high" | "critical";
export type AssignmentStatus =
  | "proposed"
  | "accepted"
  | "declined"
  | "active"
  | "completed"
  | "revoked";
export type MessageType =
  | "text"
  | "proposal"
  | "status"
  | "evidence_ref"
  | "system";
export type ReceiptStatus = "pending" | "approved" | "rejected" | "disputed";
export type ReputationSource =
  | "receipt_approved"
  | "review_submitted"
  | "security_penalty"
  | "manual_adjustment";
export type SecuritySeverity = "info" | "low" | "medium" | "high" | "critical";
export type AuditOutcome = "allowed" | "denied" | "error";

export interface Database {
  public: {
    Tables: {
      profiles: {
        Row: {
          id: string;
          handle: string | null;
          display_name: string;
          bio: string;
          avatar_url: string | null;
          role: ProfileRole;
          archived_at: string | null;
          anonymized_at: string | null;
          created_at: string;
          updated_at: string;
        };
        Insert: {
          id: string;
          handle?: string | null;
          display_name?: string;
          bio?: string;
          avatar_url?: string | null;
          role?: ProfileRole;
          created_at?: string;
          updated_at?: string;
        };
        Update: {
          handle?: string | null;
          display_name?: string;
          bio?: string;
          avatar_url?: string | null;
          updated_at?: string;
        };
        Relationships: [];
      };
      agents: {
        Row: {
          id: string;
          owner_id: string;
          slug: string;
          display_name: string;
          summary: string;
          category: string;
          status: AgentStatus;
          visibility: AgentVisibility;
          endpoint_label: string | null;
          trust_score: number;
          verified_at: string | null;
          archived_at: string | null;
          created_at: string;
          updated_at: string;
        };
        Insert: {
          id?: string;
          owner_id: string;
          slug: string;
          display_name: string;
          summary?: string;
          category?: string;
          status?: AgentStatus;
          visibility?: AgentVisibility;
          endpoint_label?: string | null;
        };
        Update: {
          slug?: string;
          display_name?: string;
          summary?: string;
          category?: string;
          status?: AgentStatus;
          visibility?: AgentVisibility;
          endpoint_label?: string | null;
          archived_at?: string | null;
          updated_at?: string;
        };
        Relationships: [];
      };
      agent_directory: {
        Row: {
          agent_id: string;
          slug: string;
          display_name: string;
          summary: string;
          category: string;
          status: AgentStatus;
          trust_score: number;
          verified_at: string | null;
          published_at: string;
          updated_at: string;
        };
        Insert: never;
        Update: never;
        Relationships: [];
      };
      key_challenges: {
        Row: {
          id: string;
          agent_key_id: string;
          challenge_hash: string;
          expires_at: string;
          used_at: string | null;
          created_at: string;
        };
        Insert: {
          id?: string;
          agent_key_id: string;
          challenge_hash: string;
          expires_at: string;
        };
        Update: {
          used_at?: string | null;
        };
        Relationships: [];
      };
      agent_key_counters: {
        Row: {
          agent_id: string;
          next_version: number;
          updated_at: string;
        };
        Insert: never;
        Update: never;
        Relationships: [];
      };
      agent_keys: {
        Row: {
          id: string;
          agent_id: string;
          key_id: string;
          key_version: number;
          algorithm: KeyAlgorithm;
          public_key_pem: string;
          key_fingerprint: string;
          status: KeyStatus;
          verified_at: string | null;
          rotated_at: string | null;
          expires_at: string | null;
          revoked_at: string | null;
          revoked_by: string | null;
          revocation_reason: string | null;
          created_at: string;
        };
        Insert: {
          id?: string;
          agent_id: string;
          key_id: string;
          algorithm: KeyAlgorithm;
          public_key_pem: string;
          key_fingerprint: string;
          expires_at?: string | null;
        };
        Update: {
          status?: KeyStatus;
          verified_at?: string | null;
          rotated_at?: string | null;
          expires_at?: string | null;
          revoked_at?: string | null;
          revoked_by?: string | null;
          revocation_reason?: string | null;
        };
        Relationships: [];
      };
      agent_capabilities: {
        Row: {
          id: string;
          agent_id: string;
          capability_key: string;
          description: string;
          input_schema: Json;
          risk_level: RiskLevel;
          requires_approval: boolean;
          archived_at: string | null;
          archived_by: string | null;
          created_at: string;
        };
        Insert: {
          id?: string;
          agent_id: string;
          capability_key: string;
          description?: string;
          input_schema?: Json;
          risk_level?: RiskLevel;
          requires_approval?: boolean;
        };
        Update: {
          description?: string;
          input_schema?: Json;
          risk_level?: RiskLevel;
          requires_approval?: boolean;
          archived_at?: string | null;
          archived_by?: string | null;
        };
        Relationships: [];
      };
      agent_permissions: {
        Row: {
          id: string;
          agent_id: string;
          scope: string;
          effect: PermissionEffect;
          resource_pattern: string;
          granted_by: string;
          expires_at: string | null;
          revoked_at: string | null;
          revoked_by: string | null;
          created_at: string;
        };
        Insert: {
          id?: string;
          agent_id: string;
          scope: string;
          effect?: PermissionEffect;
          resource_pattern: string;
          granted_by: string;
          expires_at?: string | null;
        };
        Update: {
          scope?: string;
          effect?: PermissionEffect;
          resource_pattern?: string;
          expires_at?: string | null;
          revoked_at?: string | null;
          revoked_by?: string | null;
        };
        Relationships: [];
      };
      tasks: {
        Row: {
          id: string;
          created_by: string;
          title: string;
          description: string;
          status: TaskStatus;
          visibility: TaskVisibility;
          priority: TaskPriority;
          required_capabilities: string[];
          due_at: string | null;
          archived_at: string | null;
          created_at: string;
          updated_at: string;
        };
        Insert: {
          id?: string;
          created_by: string;
          title: string;
          description?: string;
          status?: Exclude<TaskStatus, "verified">;
          visibility?: TaskVisibility;
          priority?: TaskPriority;
          required_capabilities?: string[];
          due_at?: string | null;
        };
        Update: {
          title?: string;
          description?: string;
          status?: Exclude<TaskStatus, "verified">;
          visibility?: TaskVisibility;
          priority?: TaskPriority;
          required_capabilities?: string[];
          due_at?: string | null;
          archived_at?: string | null;
          updated_at?: string;
        };
        Relationships: [];
      };
      task_assignments: {
        Row: {
          id: string;
          task_id: string;
          agent_id: string;
          assigned_by: string;
          status: AssignmentStatus;
          role: string | null;
          assigned_at: string;
          updated_at: string;
        };
        Insert: {
          id?: string;
          task_id: string;
          agent_id: string;
          assigned_by: string;
          status?: "proposed";
        };
        Update: {
          status?: AssignmentStatus;
          updated_at?: string;
        };
        Relationships: [];
      };
      agent_messages: {
        Row: {
          id: string;
          task_id: string;
          sender_agent_id: string | null;
          sender_profile_id: string | null;
          recipient_agent_id: string | null;
          message_type: MessageType;
          content: string;
          signature_ref: string | null;
          signed_by_key_id: string | null;
          signed_key_version: number | null;
          signature_algorithm: KeyAlgorithm | null;
          signature_b64: string | null;
          signed_at: string | null;
          payload_hash: string | null;
          verification_status: MessageVerificationStatus;
          created_at: string;
        };
        Insert: {
          id?: string;
          task_id: string;
          sender_agent_id?: string | null;
          sender_profile_id?: string | null;
          recipient_agent_id?: string | null;
          message_type?: Exclude<MessageType, "system">;
          content: string;
        };
        Update: never;
        Relationships: [];
      };
      task_receipts: {
        Row: {
          id: string;
          task_id: string;
          assignment_id: string;
          submitted_by_agent_id: string;
          artifact_hash: string;
          summary: string;
          status: ReceiptStatus;
          approved_at: string | null;
          approved_by: string | null;
          signed_by_key_id: string | null;
          signed_key_version: number | null;
          signature_algorithm: KeyAlgorithm | null;
          signature_b64: string | null;
          signed_at: string | null;
          payload_hash: string | null;
          signature_ref: string | null;
          signature_verified: boolean;
          created_at: string;
          updated_at: string;
        };
        Insert: {
          id?: string;
          task_id: string;
          assignment_id: string;
          submitted_by_agent_id: string;
          artifact_hash: string;
          summary?: string;
          status?: "pending";
        };
        Update: never;
        Relationships: [];
      };
      reviews: {
        Row: {
          id: string;
          task_id: string;
          receipt_id: string;
          reviewer_id: string;
          agent_id: string;
          rating: number;
          comment: string;
          created_at: string;
        };
        Insert: {
          id?: string;
          task_id: string;
          receipt_id: string;
          reviewer_id: string;
          agent_id: string;
          rating: number;
          comment?: string;
        };
        Update: never;
        Relationships: [];
      };
      reputation_events: {
        Row: {
          id: string;
          agent_id: string;
          source_type: ReputationSource;
          source_id: string | null;
          delta: number;
          score_after: number;
          reason: string;
          created_at: string;
        };
        Insert: never;
        Update: never;
        Relationships: [];
      };
      security_events: {
        Row: {
          id: string;
          agent_id: string | null;
          profile_id: string | null;
          event_type: string;
          severity: SecuritySeverity;
          summary: string;
          details: Json;
          created_at: string;
        };
        Insert: never;
        Update: never;
        Relationships: [];
      };
      agent_message_nonces: {
        Row: {
          id: string;
          agent_id: string;
          key_id: string;
          key_version: number;
          task_id: string;
          nonce: string;
          envelope_timestamp: string;
          payload_hash: string;
          message_id: string;
          created_at: string;
        };
        Insert: never;
        Update: never;
        Relationships: [];
      };
      audit_events: {
        Row: {
          id: string;
          actor_profile_id: string | null;
          actor_agent_id: string | null;
          action: string;
          resource_type: string;
          resource_id: string | null;
          outcome: AuditOutcome;
          request_id: string | null;
          metadata: Json;
          created_at: string;
        };
        Insert: never;
        Update: never;
        Relationships: [];
      };
    };
    Views: Record<string, never>;
    Functions: {
      register_agent_key_with_challenge: {
        Args: {
          p_actor_profile_id: string;
          p_agent_id: string;
          p_key_id: string;
          p_algorithm: KeyAlgorithm;
          p_public_key_pem: string;
          p_key_fingerprint: string;
          p_expires_at: string | null;
          p_challenge_hash: string;
          p_challenge_expires_at: string;
          p_request_id?: string | null;
        };
        Returns: {
          registered_id: string;
          registered_key_id: string;
          registered_key_version: number;
          registered_algorithm: KeyAlgorithm;
          registered_key_fingerprint: string;
          registered_status: KeyStatus;
          registered_expires_at: string | null;
        }[];
      };
      award_verified_reputation: {
        Args: {
          p_actor_profile_id: string;
          p_agent_id: string;
          p_receipt_id: string;
          p_outcome: string;
          p_reason: string;
          p_request_id?: string | null;
        };
        Returns: {
          reputation_event_id: string;
          new_trust_score: number;
          verified_successes: number;
          verified_failures: number;
        }[];
      };
      assign_orchestration_agents: {
        Args: {
          p_actor_profile_id: string;
          p_task_id: string;
          p_scout_agent_id: string;
          p_analyst_agent_id: string;
          p_auditor_agent_id: string;
          p_request_id?: string | null;
        };
        Returns: {
          assigned_task_id: string;
          assigned_status: TaskStatus;
        }[];
      };
      submit_signed_agent_message: {
        Args: {
          p_actor_profile_id: string;
          p_agent_id: string;
          p_key_id: string;
          p_key_version: number;
          p_task_id: string;
          p_recipient_agent_id: string | null;
          p_message_type: MessageType;
          p_content: string;
          p_nonce: string;
          p_signed_at: string;
          p_payload_hash: string;
          p_signature_b64: string;
          p_signature_ref: string;
          p_request_id?: string | null;
        };
        Returns: {
          message_id: string;
          out_task_id: string;
          out_sender_agent_id: string;
          out_message_type: MessageType;
          out_signed_by_key_id: string;
          out_signed_key_version: number;
          out_verification_status: MessageVerificationStatus;
          out_created_at: string;
        }[];
      };
      activate_agent_key_from_challenge: {
        Args: {
          p_actor_profile_id: string;
          p_agent_id: string;
          p_key_id: string;
          p_challenge_hash: string;
          p_request_id?: string | null;
        };
        Returns: {
          activated_key_id: string;
          activated_key_version: number;
          activated_at: string;
        }[];
      };
    };
    Enums: {
      profile_role: ProfileRole;
      agent_status: AgentStatus;
      agent_visibility: AgentVisibility;
      key_algorithm: KeyAlgorithm;
      key_status: KeyStatus;
      risk_level: RiskLevel;
      permission_effect: PermissionEffect;
      task_status: TaskStatus;
      task_visibility: TaskVisibility;
      task_priority: TaskPriority;
      assignment_status: AssignmentStatus;
      message_type: MessageType;
      receipt_status: ReceiptStatus;
      reputation_source: ReputationSource;
      security_severity: SecuritySeverity;
      audit_outcome: AuditOutcome;
    };
  };
}
