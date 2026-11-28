import { createClient, SupabaseClient } from '@supabase/supabase-js';
import { config } from '../config';

export class SupabaseAdapter {
  private adminClient: SupabaseClient | null = null;
  private anonClient: SupabaseClient | null = null;
  public isConfigured: boolean = false;

  constructor() {
    this.initClients();
  }

  private initClients(): void {
    if (!config.supabaseUrl) {
      this.isConfigured = false;
      return;
    }

    if (!config.supabaseServiceRoleKey && !config.supabaseAnonKey) {
      this.isConfigured = false;
      return;
    }

    // Initialize privileged admin client with service_role key (strictly backend-only)
    if (config.supabaseServiceRoleKey) {
      this.adminClient = createClient(config.supabaseUrl, config.supabaseServiceRoleKey, {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      });
    }

    // Initialize public/anon client
    if (config.supabaseAnonKey) {
      this.anonClient = createClient(config.supabaseUrl, config.supabaseAnonKey, {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      });
    }

    this.isConfigured = Boolean(this.adminClient || this.anonClient);
  }

  /**
   * Asserts that Supabase configuration is valid; throws clear error if any required variable is missing.
   */
  public assertConfigured(): void {
    const missing: string[] = [];
    if (!config.supabaseUrl) missing.push('SUPABASE_URL');
    if (!config.supabaseServiceRoleKey && !config.supabaseAnonKey) {
      missing.push('SUPABASE_SERVICE_ROLE_KEY or SUPABASE_ANON_KEY');
    }

    if (missing.length > 0) {
      throw new Error(
        `[SUPABASE CONFIG ERROR]: Missing required Supabase environment variable(s): ${missing.join(', ')}. Check your .env configuration.`
      );
    }
  }

  /**
   * Returns privileged service_role client for backend administration, sync procedures,
   * and authoritative authorization evaluations.
   */
  public getAdminClient(): SupabaseClient {
    this.assertConfigured();
    if (!this.adminClient) {
      throw new Error('[SUPABASE]: Service role client not available. SUPABASE_SERVICE_ROLE_KEY is required for this operation.');
    }
    return this.adminClient;
  }

  /**
   * Returns unprivileged anon client for public queries.
   */
  public getAnonClient(): SupabaseClient {
    this.assertConfigured();
    if (!this.anonClient) {
      throw new Error('[SUPABASE]: Anon client not available. SUPABASE_ANON_KEY is required.');
    }
    return this.anonClient;
  }

  /**
   * Returns primary backend client (service_role client preferred, falls back to anon client).
   */
  public getClient(): SupabaseClient {
    this.assertConfigured();
    return this.adminClient || this.anonClient!;
  }

  /**
   * Creates a user-scoped Supabase client that forwards the user's JWT
   * so Row Level Security (RLS) is evaluated under that user's identity.
   */
  public getUserClient(userJwt: string): SupabaseClient {
    this.assertConfigured();
    const key = config.supabaseAnonKey || config.supabaseServiceRoleKey;
    return createClient(config.supabaseUrl, key, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
      global: {
        headers: {
          Authorization: `Bearer ${userJwt}`,
        },
      },
    });
  }
}

export const supabaseAdapter = new SupabaseAdapter();
