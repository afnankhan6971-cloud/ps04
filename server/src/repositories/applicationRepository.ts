import { supabaseAdapter } from '../adapters/supabaseAdapter';
import { DemoApplication, ApplicationRequirement } from '@unified-vault/shared';

export class ApplicationRepository {
  /**
   * Fetches all active applications from public.applications along with their requirements.
   */
  public async findAll(): Promise<DemoApplication[]> {
    const supabase = supabaseAdapter.getClient();
    const { data: apps, error: appsError } = await supabase
      .from('applications')
      .select('*')
      .eq('enabled', true)
      .order('name', { ascending: true });

    if (appsError) {
      throw new Error(`[ApplicationRepository.findAll] Error fetching applications: ${appsError.message}`);
    }

    if (!apps || apps.length === 0) {
      return [];
    }

    const appIds = apps.map((a) => a.id);
    const { data: reqs, error: reqsError } = await supabase
      .from('application_requirements')
      .select('*')
      .in('application_id', appIds);

    if (reqsError) {
      throw new Error(`[ApplicationRepository.findAll] Error fetching requirements: ${reqsError.message}`);
    }

    const reqsByAppId: Record<string, ApplicationRequirement[]> = {};
    for (const req of reqs || []) {
      if (!reqsByAppId[req.application_id]) {
        reqsByAppId[req.application_id] = [];
      }
      reqsByAppId[req.application_id].push({
        id: req.id,
        application_id: req.application_id,
        requirement_type: req.requirement_type,
        requirement_key: req.requirement_key,
        required: req.required,
      });
    }

    return apps.map((app) => ({
      id: app.id,
      slug: app.slug,
      name: app.name,
      description: app.description,
      recipient_label: app.recipient_label,
      purpose: app.purpose,
      enabled: app.enabled,
      created_at: app.created_at,
      requirements: reqsByAppId[app.id] || [],
    }));
  }

  /**
   * Fetches a single application by UUID or unique slug.
   * Returns undefined if not found.
   */
  public async findById(idOrSlug: string): Promise<DemoApplication | undefined> {
    const supabase = supabaseAdapter.getClient();
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(idOrSlug);

    let query = supabase.from('applications').select('*');
    if (isUuid) {
      query = query.eq('id', idOrSlug);
    } else {
      query = query.eq('slug', idOrSlug);
    }

    const { data: app, error: appError } = await query.maybeSingle();

    if (appError) {
      throw new Error(`[ApplicationRepository.findById] Error fetching application: ${appError.message}`);
    }

    if (!app) {
      return undefined;
    }

    const { data: reqs, error: reqsError } = await supabase
      .from('application_requirements')
      .select('*')
      .eq('application_id', app.id);

    if (reqsError) {
      throw new Error(`[ApplicationRepository.findById] Error fetching requirements: ${reqsError.message}`);
    }

    const requirements: ApplicationRequirement[] = (reqs || []).map((req) => ({
      id: req.id,
      application_id: req.application_id,
      requirement_type: req.requirement_type,
      requirement_key: req.requirement_key,
      required: req.required,
    }));

    return {
      id: app.id,
      slug: app.slug,
      name: app.name,
      description: app.description,
      recipient_label: app.recipient_label,
      purpose: app.purpose,
      enabled: app.enabled,
      created_at: app.created_at,
      requirements,
    };
  }

  /**
   * Fetches application requirements for a given application ID.
   */
  public async getRequirements(applicationId: string): Promise<ApplicationRequirement[]> {
    const supabase = supabaseAdapter.getClient();
    const { data: reqs, error } = await supabase
      .from('application_requirements')
      .select('*')
      .eq('application_id', applicationId);

    if (error) {
      throw new Error(`[ApplicationRepository.getRequirements] Error fetching requirements: ${error.message}`);
    }

    return (reqs || []).map((req) => ({
      id: req.id,
      application_id: req.application_id,
      requirement_type: req.requirement_type,
      requirement_key: req.requirement_key,
      required: req.required,
    }));
  }
}

export const applicationRepository = new ApplicationRepository();
