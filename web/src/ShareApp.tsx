import { Alert, AppShell, Group, Stack, Text, Title } from '@mantine/core';
import { hasShareToken, shareApi } from './api';
import { ShareView } from './components/ShareView';

/** The page a share link opens, served by bulkhead-web's share listener under /s/. */
export function ShareApp() {
  const denied = (
    <Alert color="red" title="This share link does not work">
      It was revoked, has expired, or was not copied whole. Ask whoever shared the sandbox for a new link.
    </Alert>
  );
  return (
    <AppShell header={{ height: 52 }} padding="lg">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Title order={3}>Bulkhead</Title>
          <Text size="sm" c="dimmed">
            shared sandbox
          </Text>
        </Group>
      </AppShell.Header>
      <AppShell.Main>
        <Stack maw={1100} mx="auto">
          {hasShareToken() ? <ShareView id="share" source={shareApi} denied={denied} /> : denied}
        </Stack>
      </AppShell.Main>
    </AppShell>
  );
}
