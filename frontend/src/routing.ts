import type { MouseEvent } from 'react';
import type { View } from './types';

export interface Route { reportId: string | null; view: View; findingId: string | null }

export function readRoute(): Route {
  const params = new URLSearchParams(location.search);
  const requested = params.get('view');
  const view = requested === 'findings' || requested === 'score' || requested === 'ai' ? requested : 'overview';
  return { reportId: params.get('report'), view, findingId: params.get('finding') };
}

export function reportHref(id: string, view: View = 'overview', findingId?: string | null) {
  const params = new URLSearchParams({ report: id });
  if (view !== 'overview') params.set('view', view);
  if (findingId) params.set('finding', findingId);
  return `/?${params}`;
}

export function sameTab(event: MouseEvent<HTMLAnchorElement>) {
  if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return false;
  event.preventDefault();
  return true;
}
