import { supabaseAdapter } from '../adapters/supabaseAdapter';
import { UserProfile } from '@unified-vault/shared';

export class ProfileRepository {
  /**
   * Fetches user profile from public.profiles by user UUID.
   * Returns undefined if no profile row exists.
   */
  public async findByUserId(userId: string): Promise<UserProfile | undefined> {
    const supabase = supabaseAdapter.getAdminClient();
    const { data, error } = await supabase
      .from('profiles')
      .select('*')
      .eq('id', userId)
      .maybeSingle();

    if (error) {
      throw new Error(`[ProfileRepository.findByUserId] Database error: ${error.message}`);
    }

    if (!data) {
      return undefined;
    }

    return {
      id: data.id,
      full_name: data.full_name,
      date_of_birth: data.date_of_birth ?? null,
      email: data.email,
      phone: data.phone,
      address_line: data.address_line ?? null,
      city: data.city ?? null,
      state: data.state ?? null,
      postal_code: data.postal_code ?? null,
      institution: data.institution ?? null,
      degree: data.degree ?? null,
      branch: data.branch ?? null,
      semester: data.semester ?? null,
      created_at: data.created_at,
      updated_at: data.updated_at,
    };
  }

  /**
   * Upserts user profile into public.profiles by primary key `id`.
   * Trigger `trg_profiles_updated_at` automatically updates `updated_at`.
   */
  public async upsert(profile: UserProfile): Promise<UserProfile> {
    const supabase = supabaseAdapter.getAdminClient();
    const payload = {
      id: profile.id,
      full_name: profile.full_name,
      date_of_birth: profile.date_of_birth ?? null,
      email: profile.email,
      phone: profile.phone,
      address_line: profile.address_line ?? null,
      city: profile.city ?? null,
      state: profile.state ?? null,
      postal_code: profile.postal_code ?? null,
      institution: profile.institution ?? null,
      degree: profile.degree ?? null,
      branch: profile.branch ?? null,
      semester: profile.semester ?? null,
    };

    const { data, error } = await supabase
      .from('profiles')
      .upsert(payload, { onConflict: 'id' })
      .select('*')
      .single();

    if (error) {
      throw new Error(`[ProfileRepository.upsert] Database error: ${error.message}`);
    }

    return {
      id: data.id,
      full_name: data.full_name,
      date_of_birth: data.date_of_birth ?? null,
      email: data.email,
      phone: data.phone,
      address_line: data.address_line ?? null,
      city: data.city ?? null,
      state: data.state ?? null,
      postal_code: data.postal_code ?? null,
      institution: data.institution ?? null,
      degree: data.degree ?? null,
      branch: data.branch ?? null,
      semester: data.semester ?? null,
      created_at: data.created_at,
      updated_at: data.updated_at,
    };
  }
}

export const profileRepository = new ProfileRepository();
