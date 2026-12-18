import { useEffect, useState } from 'react';
import { Anchor, AppShell, Alert, Code, Group, NavLink, Stack, Text, Title } from '@mantine/core';
import { adoptTokenFromURL, api, hasToken, isAuthError } from './api';
import { errorMessage, usePoll } from './hooks';
import { href, useRoute, type Route } from './route';
import { Overview } from './pages/Overview';
import { Sandboxes } from './pages/Sandboxes';
import { SandboxDetail } from './pages/SandboxDetail';
import { SharedSandbox } from './pages/SharedSandbox';
import { Secrets } from './pages/Secrets';
import { Credentials } from './pages/Credentials';
import { DaemonLog } from './pages/DaemonLog';
import { Shares } from './pages/Shares';

const nav: { label: string; route: Route }[] = [
  { label: 'Overview', route: { page: 'overview' } },
  { label: 'Sandboxes', route: { page: 'sandboxes' } },
  { label: 'Secrets', route: { page: 'secrets' } },
  { label: 'Credentials', route: { page: 'credentials' } },
  { label: 'Shares', route: { page: 'shares' } },
  { label: 'Daemon log', route: { page: 'logs' } },
];

export function App() {
  const route = useRoute();
  // A new link pasted into this tab: take its token and reload everything.
  const [session, setSession] = useState(0);
  useEffect(() => {
    const on = () => {
      if (adoptTokenFromURL()) setSession((n) => n + 1);
    };
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  // A cheap request that tells us whether we are connected at all.
  const daemon = usePoll(api.daemon, 5000, [session]);

  let body;
  if (!hasToken() || isAuthError(daemon.error)) {
    body = <SignedOut />;
  } else if (daemon.error !== undefined) {
    body = (
      <Alert color="red" title="Cannot reach the daemon">
        {errorMessage(daemon.error)}
        <Text size="sm" mt="xs">
          Start it with <Code>bulkhead daemon start</Code>; this page retries every few seconds.
        </Text>
      </Alert>
    );
  } else {
    body = <Page key={session} route={route} />;
  }

  const active = route.page === 'sandbox' || route.page === 'shared' ? 'sandboxes' : route.page;
  return (
    <AppShell navbar={{ width: 210, breakpoint: 'sm' }} header={{ height: 52 }} padding="lg">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Title order={3}>Bulkhead</Title>
          {daemon.data && (
            <Text size="sm" c="dimmed">
              {daemon.data.home}
            </Text>
          )}
        </Group>
      </AppShell.Header>
      <AppShell.Navbar p="xs">
        <AppShell.Section grow>
          {nav.map((n) => (
            <NavLink key={n.label} label={n.label} href={href(n.route)} active={n.route.page === active} />
          ))}
        </AppShell.Section>
        <AppShell.Section>
          <Anchor href="/third-party-licenses.txt" target="_blank" size="xs" c="dimmed">
            Third-party licenses
          </Anchor>
        </AppShell.Section>
      </AppShell.Navbar>
      <AppShell.Main>
        <Stack maw={1100}>{body}</Stack>
      </AppShell.Main>
    </AppShell>
  );
}

function Page({ route }: { route: Route }) {
  switch (route.page) {
    case 'overview':
      return <Overview />;
    case 'sandboxes':
      return <Sandboxes />;
    case 'sandbox':
      return <SandboxDetail name={route.name} />;
    case 'shared':
      return <SharedSandbox id={route.id} />;
    case 'secrets':
      return <Secrets />;
    case 'credentials':
      return <Credentials />;
    case 'shares':
      return <Shares />;
    case 'logs':
      return <DaemonLog />;
  }
}

function SignedOut() {
  return (
    <Alert color="yellow" title="Open the link bulkhead-web printed">
      This page needs the one-time link printed by <Code>bulkhead-web</Code> when it starts. The link changes
      every time it starts, so an old one no longer works.
    </Alert>
  );
}
