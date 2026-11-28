import { Response, NextFunction } from 'express';
import { applicationService } from '../services/applicationService';
import { AuthenticatedRequest } from '../types';

export class ApplicationController {
  public async list(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const applications = await applicationService.listApplications();
      res.status(200).json({
        data: { applications },
      });
    } catch (err) {
      next(err);
    }
  }

  public async getOne(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const { id } = req.params;
      const application = await applicationService.getApplication(id);
      res.status(200).json({
        data: { application },
      });
    } catch (err) {
      next(err);
    }
  }

  public async getReadiness(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const { id } = req.params;
      const readiness = await applicationService.calculateReadiness(id, req.user!.id);
      res.status(200).json({
        data: { readiness },
      });
    } catch (err) {
      next(err);
    }
  }
}

export const applicationController = new ApplicationController();
