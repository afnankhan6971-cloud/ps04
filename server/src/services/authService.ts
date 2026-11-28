import { supabaseAdapter } from '../adapters/supabaseAdapter';
import { AuthenticatedUser } from '../types';

export class AuthService {
  /**
   * Registers a new user identity in Supabase auth.users.
   * Uses admin.createUser to create confirmed identity and then signs in to acquire genuine Supabase session.
   */
  public async register(
    email: string,
    password: string,
    fullName: string
  ): Promise<{ token: string; user: AuthenticatedUser }> {
    const adminClient = supabaseAdapter.getAdminClient();
    const anonClient = supabaseAdapter.getAnonClient();

    // 1. Create genuine identity in Supabase auth.users
    const { data: created, error: createError } = await adminClient.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      user_metadata: {
        full_name: fullName,
      },
    });

    if (createError) {
      const isDuplicate =
        createError.message.toLowerCase().includes('already') ||
        createError.message.toLowerCase().includes('exists') ||
        createError.status === 422;

      const error: any = new Error(
        isDuplicate
          ? 'An account with this email address already exists'
          : createError.message
      );
      error.status = isDuplicate ? 400 : createError.status || 400;
      error.code = isDuplicate ? 'EMAIL_ALREADY_EXISTS' : 'REGISTRATION_ERROR';
      throw error;
    }

    if (!created.user) {
      const error: any = new Error('Failed to create user identity in Supabase Auth');
      error.status = 500;
      error.code = 'USER_CREATION_FAILED';
      throw error;
    }

    // 2. Sign in with password to obtain genuine Supabase access token & session
    const { data: sessionData, error: sessionError } = await anonClient.auth.signInWithPassword({
      email,
      password,
    });

    if (sessionError || !sessionData.session) {
      const error: any = new Error(sessionError?.message || 'Failed to authenticate newly registered user');
      error.status = 500;
      error.code = 'SESSION_CREATION_FAILED';
      throw error;
    }

    const user: AuthenticatedUser = {
      id: created.user.id,
      email: created.user.email || email,
      role: created.user.role,
    };

    return {
      token: sessionData.session.access_token,
      user,
    };
  }

  /**
   * Authenticates user credentials directly through Supabase Auth (GoTrue).
   */
  public async login(
    email: string,
    password: string
  ): Promise<{ token: string; user: AuthenticatedUser }> {
    const anonClient = supabaseAdapter.getAnonClient();

    const { data, error: loginError } = await anonClient.auth.signInWithPassword({
      email,
      password,
    });

    if (loginError || !data.user || !data.session) {
      const error: any = new Error('Invalid email or password');
      error.status = 401;
      error.code = 'INVALID_CREDENTIALS';
      throw error;
    }

    const user: AuthenticatedUser = {
      id: data.user.id,
      email: data.user.email || email,
      role: data.user.role,
    };

    return {
      token: data.session.access_token,
      user,
    };
  }

  /**
   * Retrieves user identity by UUID from Supabase Auth.
   */
  public async me(userId: string): Promise<AuthenticatedUser> {
    const adminClient = supabaseAdapter.getAdminClient();
    const { data, error } = await adminClient.auth.admin.getUserById(userId);

    if (error || !data.user) {
      const err: any = new Error('User not found');
      err.status = 404;
      err.code = 'USER_NOT_FOUND';
      throw err;
    }

    return {
      id: data.user.id,
      email: data.user.email || '',
      role: data.user.role,
    };
  }

  /**
   * Revokes the active session on Supabase Auth.
   */
  public async logout(token: string): Promise<void> {
    const client = supabaseAdapter.getClient();
    try {
      await client.auth.admin.signOut(token);
    } catch {
      // Admin signOut failure fallback: let client drop local storage
    }
  }
}

export const authService = new AuthService();
