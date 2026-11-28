import { profileRepository } from '../repositories/profileRepository';
import { UserProfile } from '@unified-vault/shared';

export class ProfileService {
  public async getProfile(userId: string): Promise<UserProfile> {
    const profile = await profileRepository.findByUserId(userId);
    if (!profile) {
      // Auto-create default placeholder
      return await profileRepository.upsert({
        id: userId,
        full_name: '',
        email: '',
        phone: '',
      });
    }
    return profile;
  }

  public async updateProfile(userId: string, data: Partial<UserProfile>): Promise<UserProfile> {
    // Strictly enforce that the profile belongs to the authenticated user ID
    const sanitized: UserProfile = {
      id: userId,
      full_name: (data.full_name || '').trim(),
      email: (data.email || '').trim(),
      phone: (data.phone || '').trim(),
      date_of_birth: data.date_of_birth || null,
      address_line: data.address_line || null,
      city: data.city || null,
      state: data.state || null,
      postal_code: data.postal_code || null,
      institution: data.institution || null,
      degree: data.degree || null,
      branch: data.branch || null,
      semester: data.semester || null,
    };

    if (!sanitized.full_name) {
      const error: any = new Error('Full legal name is required');
      error.status = 400;
      error.code = 'VALIDATION_ERROR';
      throw error;
    }

    return await profileRepository.upsert(sanitized);
  }
}

export const profileService = new ProfileService();
