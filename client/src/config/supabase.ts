import { createClient, SupabaseClient } from '@supabase/supabase-js';

// Strictly frontend configuration - reads ONLY public Vite environment variables
const supabaseUrl = import.meta.env.VITE_SUPABASE_URL || '';
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY || '';

// Security guard: Ensure service role key is NEVER present or exposed in client bundles
const checkPrivilegedExposure = () => {
  const envObj = import.meta.env as Record<string, string | undefined>;
  if (
    envObj['SUPABASE_SERVICE_ROLE_KEY'] ||
    envObj['VITE_SUPABASE_SERVICE_ROLE_KEY'] ||
    envObj['SERVICE_ROLE_KEY']
  ) {
    console.error('FATAL SECURITY ERROR: Privileged service role key detected in frontend environment!');
    throw new Error('Security violation: Service role key must never be exposed to the client bundle.');
  }
};

checkPrivilegedExposure();

export interface SupabaseConfig {
  url: string;
  anonKey: string;
  isConfigured: boolean;
}

export const supabaseConfig: SupabaseConfig = {
  url: supabaseUrl,
  anonKey: supabaseAnonKey,
  isConfigured: Boolean(supabaseUrl && supabaseAnonKey),
};

let clientInstance: SupabaseClient | null = null;

export const getSupabaseClient = (): SupabaseClient => {
  if (!supabaseConfig.isConfigured) {
    throw new Error(
      'Frontend Supabase client is not configured. Please ensure VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY are set in environment.'
    );
  }

  if (!clientInstance) {
    clientInstance = createClient(supabaseConfig.url, supabaseConfig.anonKey, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
      },
    });
  }

  return clientInstance;
};
