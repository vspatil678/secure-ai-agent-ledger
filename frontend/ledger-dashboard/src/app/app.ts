import { ChangeDetectionStrategy, Component, inject } from '@angular/core';

import { AuthService } from './auth/auth.service';
import { Login } from './auth/login';
import { Dashboard } from './dashboard/dashboard';

@Component({
  selector: 'app-root',
  imports: [Login, Dashboard],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (auth.isAuthenticated()) {
      <app-dashboard />
    } @else {
      <app-login />
    }
  `,
})
export class App {
  protected readonly auth = inject(AuthService);
}
