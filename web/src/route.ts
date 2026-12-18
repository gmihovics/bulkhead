import { useEffect, useState } from 'react';

// Hash routes: #/, #/sandboxes, #/sandboxes/NAME, #/secrets, #/credentials, #/logs.
export type Route =
  | { page: 'overview' }
  | { page: 'sandboxes' }
  | { page: 'sandbox'; name: string }
  | { page: 'shared'; id: string }
  | { page: 'secrets' }
  | { page: 'credentials' }
  | { page: 'shares' }
  | { page: 'logs' };

export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  switch (parts[0]) {
    case 'sandboxes':
      return parts[1] ? { page: 'sandbox', name: decodeURIComponent(parts[1]) } : { page: 'sandboxes' };
    case 'shared':
      return parts[1] ? { page: 'shared', id: decodeURIComponent(parts[1]) } : { page: 'sandboxes' };
    case 'secrets':
    case 'credentials':
    case 'shares':
    case 'logs':
      return { page: parts[0] };
    default:
      return { page: 'overview' };
  }
}

export function href(r: Route): string {
  switch (r.page) {
    case 'overview':
      return '#/';
    case 'sandbox':
      return `#/sandboxes/${encodeURIComponent(r.name)}`;
    case 'shared':
      return `#/shared/${encodeURIComponent(r.id)}`;
    default:
      return `#/${r.page}`;
  }
}

export function navigate(r: Route): void {
  window.location.hash = href(r);
}

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parseRoute(window.location.hash));
  useEffect(() => {
    const on = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return route;
}
