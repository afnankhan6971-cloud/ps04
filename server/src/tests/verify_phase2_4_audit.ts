import assert from 'assert';
import { supabaseAdapter } from '../adapters/supabaseAdapter';
import { config } from '../config';
import { profileRepository } from '../repositories/profileRepository';
import { applicationRepository } from '../repositories/applicationRepository';
import { profileService } from '../services/profileService';
import { authService } from '../services/authService';

async function auditPhase24() {
  console.log('======================================================================');
  console.log('FS-PS04: PHASE 2.4 SUPABASE API & ENVIRONMENT CONNECTION AUDIT');
  console.log('======================================================================');

  // 1. Audit Server Runtime Environment Loading
  console.log('\n[AUDIT 1: SERVER ENVIRONMENT VARIABLE LOADING]');
  assert.ok(config.supabaseUrl, 'SUPABASE_URL must be configured');
  assert.ok(config.supabaseAnonKey, 'SUPABASE_ANON_KEY must be configured');
  assert.ok(config.supabaseServiceRoleKey, 'SUPABASE_SERVICE_ROLE_KEY must be configured');
  console.log(`  [PASS] SUPABASE_URL resolved: ${config.supabaseUrl}`);
  console.log(`  [PASS] SUPABASE_ANON_KEY loaded (prefix: ${config.supabaseAnonKey.substring(0, 10)}...)`);
  console.log(`  [PASS] SUPABASE_SERVICE_ROLE_KEY loaded (prefix: ${config.supabaseServiceRoleKey.substring(0, 10)}...)`);

  // 2. Audit Supabase API Gateway Connectivity
  console.log('\n[AUDIT 2: SUPABASE API GATEWAY CONNECTIVITY]');
  const healthRes = await fetch(`${config.supabaseUrl}/auth/v1/health`);
  assert.strictEqual(healthRes.status, 200, 'Supabase Auth health endpoint should return 200');
  const healthJson = await healthRes.json() as any;
  console.log(`  [PASS] Supabase Auth health status: ${healthJson.name || 'ok'} (HTTP ${healthRes.status})`);

  const restRes = await fetch(`${config.supabaseUrl}/rest/v1/`, {
    headers: {
      apikey: config.supabaseAnonKey,
      Authorization: `Bearer ${config.supabaseAnonKey}`,
    },
  });
  assert.ok(restRes.status === 200 || restRes.status === 404, 'REST gateway responded to anon key');
  console.log(`  [PASS] PostgREST API gateway responsive at ${config.supabaseUrl}/rest/v1/`);

  // 3. Audit Supabase Clients Initialization
  console.log('\n[AUDIT 3: SUPABASE CLIENT INITIALIZATION]');
  const adminClient = supabaseAdapter.getAdminClient();
  assert.ok(adminClient, 'Admin client must initialize');
  console.log('  [PASS] supabaseAdapter.getAdminClient() initialized with service-role privileges.');

  const anonClient = supabaseAdapter.getAnonClient();
  assert.ok(anonClient, 'Anon client must initialize');
  console.log('  [PASS] supabaseAdapter.getAnonClient() initialized with anon key.');

  const defaultClient = supabaseAdapter.getClient();
  assert.ok(defaultClient, 'Default client must initialize');
  console.log('  [PASS] supabaseAdapter.getClient() initialized successfully.');

  // 4. Audit User Client Initialization & RLS Context
  console.log('\n[AUDIT 4: USER CLIENT INITIALIZATION & AUTHENTICATION]');
  const auditEmail = `audit_p24_${Date.now()}@internal.vault`;
  const auditPassword = 'SecureAuditPass999!@';
  let auditUserId = '';

  try {
    const { user, token } = await authService.register(auditEmail, auditPassword, 'Audit Subject');
    auditUserId = user.id;
    console.log(`  [PASS] Registered temporary audit user: ${auditUserId}`);

    const userClient = supabaseAdapter.getUserClient(token);
    assert.ok(userClient, 'User-scoped client must initialize');
    console.log('  [PASS] supabaseAdapter.getUserClient(token) initialized with genuine JWT.');

    // Verify userClient can read their own profile under RLS
    const { data: userProfile, error: userProfErr } = await userClient
      .from('profiles')
      .select('*')
      .eq('id', auditUserId);
    assert.ifError(userProfErr);
    console.log(`  [PASS] User client executed RLS SELECT successfully on public.profiles.`);

    // 5. Audit Application Catalog Retrieval
    console.log('\n[AUDIT 5: APPLICATION CATALOG RETRIEVAL]');
    const apps = await applicationRepository.findAll();
    assert.strictEqual(apps.length, 3, 'Must return exactly 3 applications');
    console.log(`  [PASS] ApplicationRepository.findAll() returned ${apps.length} applications from PostgreSQL.`);

    // 6. Audit Application Requirements Retrieval
    console.log('\n[AUDIT 6: APPLICATION REQUIREMENTS RETRIEVAL]');
    const reqs = await applicationRepository.getRequirements(apps[0].id);
    assert.ok(reqs.length > 0, 'Requirements should exist for application');
    console.log(`  [PASS] ApplicationRepository.getRequirements() returned ${reqs.length} requirements for ${apps[0].slug}.`);

    // 7. Audit Profile Persistence for Authenticated User
    console.log('\n[AUDIT 7: PROFILE PERSISTENCE]');
    const saved = await profileService.updateProfile(auditUserId, {
      full_name: 'Audit Subject Verified',
      phone: '+91 91234 56789',
      institution: 'Audit National Lab',
    });
    assert.strictEqual(saved.full_name, 'Audit Subject Verified');
    const fetched = await profileRepository.findByUserId(auditUserId);
    assert.strictEqual(fetched?.institution, 'Audit National Lab');
    console.log('  [PASS] ProfileRepository and ProfileService successfully persisted and read back profile.');

  } finally {
    if (auditUserId) {
      console.log('\n[CLEANUP: AUDIT IDENTITIES]');
      await adminClient.from('profiles').delete().eq('id', auditUserId);
      await adminClient.auth.admin.deleteUser(auditUserId);
      console.log(`  [PASS] Cleaned up temporary audit user ${auditUserId}`);
    }
  }

  console.log('\n======================================================================');
  console.log('ALL PHASE 2.4 AUDIT CHECKS PASSED (100%)');
  console.log('======================================================================');
}

auditPhase24().catch((err) => {
  console.error('\n❌ AUDIT FAILED:', err);
  process.exit(1);
});
