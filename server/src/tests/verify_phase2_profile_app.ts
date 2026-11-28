import assert from 'assert';
import { supabaseAdapter } from '../adapters/supabaseAdapter';
import { profileRepository } from '../repositories/profileRepository';
import { applicationRepository } from '../repositories/applicationRepository';
import { profileService } from '../services/profileService';
import { applicationService } from '../services/applicationService';

async function main() {
  console.log('--- STARTING PHASE 2.3 REPOSITORY & DATABASE VERIFICATION ---');

  const adminClient = supabaseAdapter.getAdminClient();
  const testEmailA = `verify_phase2_user_a_${Date.now()}@testvault.internal`;
  const testEmailB = `verify_phase2_user_b_${Date.now()}@testvault.internal`;
  const testPassword = 'TestPassword123!@#';

  let userAId = '';
  let userBId = '';

  try {
    // 1. Create two test Supabase Auth users
    console.log('1. Setting up Supabase Auth test users...');
    const { data: userA, error: errA } = await adminClient.auth.admin.createUser({
      email: testEmailA,
      password: testPassword,
      email_confirm: true,
    });
    if (errA || !userA.user) throw new Error(`Failed to create test user A: ${errA?.message}`);
    userAId = userA.user.id;

    const { data: userB, error: errB } = await adminClient.auth.admin.createUser({
      email: testEmailB,
      password: testPassword,
      email_confirm: true,
    });
    if (errB || !userB.user) throw new Error(`Failed to create test user B: ${errB?.message}`);
    userBId = userB.user.id;
    console.log(`   User A created: ${userAId}`);
    console.log(`   User B created: ${userBId}`);

    // 2. Profile Repository - Initial State (should be undefined)
    console.log('\n2. Verifying ProfileRepository.findByUserId for fresh user...');
    const initialProfileA = await profileRepository.findByUserId(userAId);
    assert.strictEqual(initialProfileA, undefined, 'Fresh user should have no profile initially');
    console.log('   ✓ Profile does not exist yet (returned undefined as expected)');

    // 3. Profile Service - Auto-create default placeholder
    console.log('\n3. Verifying ProfileService.getProfile auto-creation...');
    const placeholder = await profileService.getProfile(userAId);
    assert.strictEqual(placeholder.id, userAId, 'Placeholder ID should match User A UUID');
    assert.strictEqual(placeholder.full_name, '', 'Placeholder full_name should be empty string');
    console.log('   ✓ Placeholder auto-created in public.profiles');

    // 4. Profile Repository / Service - Upsert & Update
    console.log('\n4. Verifying ProfileService.updateProfile with real PostgreSQL persistence...');
    const updatedProfile = await profileService.updateProfile(userAId, {
      full_name: 'Dr. Vikram Sarabhai',
      email: testEmailA,
      phone: '+91 99999 88888',
      institution: 'Physical Research Laboratory',
      degree: 'Doctorate',
      branch: 'Cosmic Ray Physics',
      semester: 'Completed',
      city: 'Ahmedabad',
      state: 'Gujarat',
      postal_code: '380009',
    });

    assert.strictEqual(updatedProfile.id, userAId);
    assert.strictEqual(updatedProfile.full_name, 'Dr. Vikram Sarabhai');
    assert.strictEqual(updatedProfile.institution, 'Physical Research Laboratory');
    assert.strictEqual(updatedProfile.city, 'Ahmedabad');
    console.log('   ✓ Profile successfully updated via ProfileService');

    // 5. Direct PostgreSQL query to verify actual persistence in public.profiles
    console.log('\n5. Verifying direct persistence in public.profiles table...');
    const { data: dbProfile, error: dbErr } = await adminClient
      .from('profiles')
      .select('*')
      .eq('id', userAId)
      .single();

    if (dbErr) throw dbErr;
    assert.strictEqual(dbProfile.id, userAId);
    assert.strictEqual(dbProfile.full_name, 'Dr. Vikram Sarabhai');
    assert.strictEqual(dbProfile.institution, 'Physical Research Laboratory');
    assert.ok(dbProfile.created_at, 'created_at should be populated');
    assert.ok(dbProfile.updated_at, 'updated_at should be populated');
    console.log('   ✓ Profile record exists in public.profiles with timestamps');

    // 6. User Isolation / Tenant Boundary Check
    console.log('\n6. Verifying tenant isolation between User A and User B...');
    const profileB = await profileService.getProfile(userBId);
    assert.strictEqual(profileB.id, userBId);
    assert.notStrictEqual(profileB.full_name, 'Dr. Vikram Sarabhai');
    assert.strictEqual(profileB.full_name, '');
    console.log('   ✓ User B cannot see or overwrite User A profile');

    // 7. Applications Catalog - List All
    console.log('\n7. Verifying ApplicationRepository.findAll()...');
    const apps = await applicationRepository.findAll();
    assert.ok(Array.isArray(apps), 'Applications should be an array');
    assert.strictEqual(apps.length, 3, 'Must return the 3 seeded applications');
    console.log(`   ✓ Found ${apps.length} applications:`);
    apps.forEach((a) => {
      console.log(`     - [${a.slug}] "${a.name}" (requirements: ${a.requirements?.length})`);
    });

    // Verify all 3 seeded slugs exist
    const slugs = apps.map((a) => a.slug).sort();
    assert.deepStrictEqual(slugs, [
      'fintech-swe-internship',
      'health-research-fellowship',
      'state-merit-scholarship',
    ]);
    console.log('   ✓ All 3 pre-seeded applications matched expected slugs');

    // 8. Application Repository - findById (by UUID and by Slug)
    console.log('\n8. Verifying ApplicationRepository.findById (by UUID and Slug)...');
    const scholarshipBySlug = await applicationRepository.findById('state-merit-scholarship');
    assert.ok(scholarshipBySlug, 'Should find application by slug');
    assert.strictEqual(scholarshipBySlug.id, 'a1111111-1111-1111-1111-111111111111');

    const scholarshipByUuid = await applicationRepository.findById('a1111111-1111-1111-1111-111111111111');
    assert.ok(scholarshipByUuid, 'Should find application by UUID');
    assert.strictEqual(scholarshipByUuid.slug, 'state-merit-scholarship');
    console.log('   ✓ Application found by both slug and UUID');

    // 9. Application Requirements
    console.log('\n9. Verifying Application Requirements from public.application_requirements...');
    const reqs = await applicationRepository.getRequirements('a1111111-1111-1111-1111-111111111111');
    assert.ok(Array.isArray(reqs), 'Requirements should be an array');
    assert.strictEqual(reqs.length, 10, 'State merit scholarship should have 10 requirements (7 profile + 3 doc)');
    const profileReqs = reqs.filter((r) => r.requirement_type === 'profile_field');
    const docReqs = reqs.filter((r) => r.requirement_type === 'document_category');
    assert.strictEqual(profileReqs.length, 7);
    assert.strictEqual(docReqs.length, 3);
    console.log(`   ✓ Requirements confirmed: 7 profile fields, 3 document categories`);

    // 10. Application Readiness Calculation
    console.log('\n10. Verifying ApplicationService.calculateReadiness against database profile...');
    const readiness = await applicationService.calculateReadiness('state-merit-scholarship', userAId);
    assert.strictEqual(readiness.application_id, 'a1111111-1111-1111-1111-111111111111');
    console.log(`    Score: ${readiness.score}%`);
    console.log(`    Provided profile fields: ${readiness.provided_profile_fields.join(', ')}`);
    console.log(`    Missing profile fields: ${readiness.missing_profile_fields.join(', ')}`);
    console.log(`    Provided doc categories: ${readiness.provided_document_categories.join(', ')}`);
    console.log(`    Missing doc categories: ${readiness.missing_document_categories.join(', ')}`);
    assert.ok(readiness.provided_profile_fields.includes('institution'), 'Institution was provided in profile');
    assert.ok(readiness.provided_profile_fields.includes('full_name'), 'Full name was provided in profile');
    assert.ok(readiness.score > 0, 'Readiness score should be > 0');
    console.log('   ✓ Readiness calculation verified with live PostgreSQL profile and catalog');

    // 11. Verify Seed Data Integrity (zero catalog records mutated or deleted)
    console.log('\n11. Verifying seed data catalog integrity...');
    const { count: appCount, error: countErr } = await adminClient
      .from('applications')
      .select('*', { count: 'exact', head: true });
    if (countErr) throw countErr;
    assert.strictEqual(appCount, 3, 'applications count must remain exactly 3');

    const { count: reqCount, error: reqCountErr } = await adminClient
      .from('application_requirements')
      .select('*', { count: 'exact', head: true });
    if (reqCountErr) throw reqCountErr;
    assert.strictEqual(reqCount, 31, 'application_requirements count must remain exactly 31');
    console.log('   ✓ Application catalog seed data untouched (3 applications, 31 requirements)');

    console.log('\n--- ALL PHASE 2.3 VERIFICATIONS PASSED SUCCESSFULLY ---');
  } finally {
    // Clean up test identities and profiles
    console.log('\nCleaning up test identities...');
    if (userAId) {
      await adminClient.from('profiles').delete().eq('id', userAId);
      await adminClient.auth.admin.deleteUser(userAId);
    }
    if (userBId) {
      await adminClient.from('profiles').delete().eq('id', userBId);
      await adminClient.auth.admin.deleteUser(userBId);
    }
    console.log('Test identities cleaned up.');
  }
}

main().catch((err) => {
  console.error('\n❌ VERIFICATION FAILED:', err);
  process.exit(1);
});
