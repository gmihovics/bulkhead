import { useState } from 'react';
import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Group,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core';
import { api, isAuthError, type Decision, type EgressEntry, type Sandbox } from '../api';
import { errorMessage, notifyWarnings, useAction, usePoll } from '../hooks';
import { dateTime } from '../format';
import { href, navigate } from '../route';
import { LogView } from '../components/LogView';
import { Section } from '../components/Section';
import { StateBadge } from '../components/StateBadge';
import { SandboxActions } from './Sandboxes';
import { SandboxTerminal } from '../components/Terminal';
import { RemoveSandbox } from './RemoveSandbox';

export function SandboxDetail({ name }: { name: string }) {
  const sb = usePoll(() => api.sandbox(name), 3000, [name]);
  const [removing, setRemoving] = useState(false);

  if (sb.error !== undefined && !isAuthError(sb.error)) {
    return (
      <Alert color="red" title={name}>
        {errorMessage(sb.error)} <Anchor href={href({ page: 'sandboxes' })}>All sandboxes</Anchor>
      </Alert>
    );
  }
  if (!sb.data) return null;
  const s = sb.data;
  return (
    <>
      <Group justify="space-between">
        <Group>
          <Title order={2}>{s.name}</Title>
          <StateBadge state={s.state} supervisor={s.supervisor} />
        </Group>
        <SandboxActions sb={s} onChange={sb.refresh} onRemove={() => setRemoving(true)} />
      </Group>
      {s.supervisor?.outdated && (
        <Alert color="orange" title="Restart needed">
          This sandbox was started by an older bulkhead. It keeps working with the credentials it has, but credential
          and secret changes reach it only after a restart: Stop, then Start.
        </Alert>
      )}
      <Info sb={s} />
      <SimpleGrid cols={{ base: 1, md: 2 }}>
        <PolicyEditor sb={s} onChange={sb.refresh} />
        <CredentialGrants sb={s} onChange={sb.refresh} />
      </SimpleGrid>
      <TerminalSection sandbox={s} />
      <Egress name={s.name} onAllowed={sb.refresh} />
      <Section title="Logs">
        <Tabs defaultValue="supervisor" keepMounted={false}>
          <Tabs.List mb="sm">
            <Tabs.Tab value="supervisor">Supervisor</Tabs.Tab>
            <Tabs.Tab value="console">Console</Tabs.Tab>
          </Tabs.List>
          <Tabs.Panel value="supervisor">
            <LogView load={(n) => api.sandboxLog(s.name, 'supervisor', n)} deps={[s.name]} />
          </Tabs.Panel>
          <Tabs.Panel value="console">
            <LogView load={(n) => api.sandboxLog(s.name, 'console', n)} deps={[s.name]} />
          </Tabs.Panel>
        </Tabs>
      </Section>
      <RemoveSandbox
        sandbox={removing ? s : undefined}
        onClose={() => setRemoving(false)}
        onRemoved={() => navigate({ page: 'sandboxes' })}
      />
    </>
  );
}

function TerminalSection({ sandbox }: { sandbox: Sandbox }) {
  const [open, setOpen] = useState(false);
  const running = sandbox.state === 'running';
  return (
    <Section
      title="Terminal"
      actions={
        !open && (
          <Button size="xs" disabled={!running} onClick={() => setOpen(true)}>
            Open terminal
          </Button>
        )
      }
    >
      {open ? (
        <SandboxTerminal name={sandbox.name} onClose={() => setOpen(false)} />
      ) : (
        <Text size="sm" c="dimmed">
          {running ? 'A login shell in this sandbox, in your browser.' : 'Start the sandbox to open a shell.'}
        </Text>
      )}
    </Section>
  );
}

function Info({ sb }: { sb: Sandbox }) {
  const rows: [string, string][] = [
    ['Image', sb.image],
    ['Workspace', sb.workspace ?? 'none'],
    ['CPUs', String(sb.cpus)],
    ['Memory', `${sb.memoryMiB} MiB`],
    ['Docker', sb.docker ? 'yes' : 'no'],
    ['Default user', sb.user || 'image default'],
    ['Created', dateTime(sb.createdAt)],
  ];
  return (
    <Section title="Sandbox">
      <SimpleGrid cols={{ base: 2, md: 4 }} spacing="sm">
        {rows.map(([k, v]) => (
          <div key={k}>
            <Text size="xs" c="dimmed">
              {k}
            </Text>
            <Text size="sm" style={{ wordBreak: 'break-all' }}>
              {v}
            </Text>
          </div>
        ))}
      </SimpleGrid>
      <Text size="sm" c="dimmed" mt="md">
        Or open a shell from a terminal: <code>bulkhead exec {sb.name}</code>.
      </Text>
    </Section>
  );
}

function PolicyEditor({ sb, onChange }: { sb: Sandbox; onChange: () => void }) {
  const [host, setHost] = useState('');
  const [busy, run] = useAction();
  const change = async (c: Parameters<typeof api.changePolicy>[1], done: string) => {
    const ok = await run(() => api.changePolicy(sb.name, c), done);
    onChange();
    return ok;
  };
  const add = async () => {
    const h = host.trim();
    if (h && (await change({ allow: [h] }, `${h} allowed`))) setHost('');
  };
  const allow = sb.policy.allow ?? [];
  return (
    <Section title="Egress policy">
      <Stack gap="sm">
        <Text size="sm" c="dimmed">
          Changes apply to a running sandbox at once; revoking a host closes its open connections.
        </Text>
        <Switch
          label="Allow any public host"
          checked={!!sb.policy.allowAll}
          disabled={busy}
          onChange={(e) => change({ allowAll: e.currentTarget.checked }, 'policy updated')}
        />
        <Switch
          label="Allow private networks (LAN, loopback, cloud metadata)"
          color="red"
          checked={!!sb.policy.allowPrivate}
          disabled={busy}
          onChange={(e) => change({ allowPrivate: e.currentTarget.checked }, 'policy updated')}
        />
        <Group gap={6}>
          {allow.length === 0 && <Text size="sm">No hosts allowed.</Text>}
          {allow.map((h) => (
            <Badge
              key={h}
              variant="light"
              rightSection={
                <Tooltip label={`Revoke ${h}`}>
                  <ActionIcon size="xs" variant="transparent" aria-label={`Revoke ${h}`} onClick={() => change({ revoke: [h] }, `${h} revoked`)}>
                    ×
                  </ActionIcon>
                </Tooltip>
              }
            >
              {h}
            </Badge>
          ))}
        </Group>
        <Group gap="xs" align="flex-end">
          <TextInput
            placeholder="api.example.com or *.example.com"
            value={host}
            onChange={(e) => setHost(e.currentTarget.value)}
            onKeyDown={(e) => e.key === 'Enter' && add()}
            style={{ flex: 1 }}
            aria-label="Host to allow"
          />
          <Button onClick={add} loading={busy} disabled={!host.trim()}>
            Allow
          </Button>
        </Group>
      </Stack>
    </Section>
  );
}

function CredentialGrants({ sb, onChange }: { sb: Sandbox; onChange: () => void }) {
  const creds = usePoll(api.credentials, 10000);
  const [pick, setPick] = useState<string | null>(null);
  const [busy, run] = useAction();
  const granted = sb.credentials ?? [];
  const change = async (grant: string[], revoke: string[], done: string) => {
    await run(async () => {
      const res = await api.changeCredentials(sb.name, grant, revoke);
      notifyWarnings(res.warnings);
      if (res.addedHosts?.length) done += `; allowed ${res.addedHosts.join(', ')}`;
    }, done);
    setPick(null);
    onChange();
  };
  const available = new Map(creds.data?.map((c) => [c.name, c]) ?? []);
  return (
    <Section title="Credentials">
      <Stack gap="sm">
        <Text size="sm" c="dimmed">
          The proxy adds these on requests to their hosts; values never enter the sandbox.
        </Text>
        {granted.length === 0 && <Text size="sm">None granted.</Text>}
        {granted.map((c) => (
          <Group key={c} justify="space-between">
            <Group gap="xs">
              <Text>{c}</Text>
              {available.get(c) && !available.get(c)?.available && (
                <Badge color="orange" variant="light">
                  value unavailable
                </Badge>
              )}
            </Group>
            <Button size="xs" variant="subtle" color="red" loading={busy} onClick={() => change([], [c], `${c} revoked`)}>
              Revoke
            </Button>
          </Group>
        ))}
        <Group gap="xs" align="flex-end">
          <Select
            placeholder="Grant a credential"
            data={(creds.data ?? []).filter((c) => !granted.includes(c.name)).map((c) => ({ value: c.name, label: `${c.name} (${c.host})` }))}
            value={pick}
            onChange={setPick}
            style={{ flex: 1 }}
            aria-label="Credential to grant"
          />
          <Button disabled={!pick} loading={busy} onClick={() => pick && change([pick], [], `${pick} granted`)}>
            Grant
          </Button>
        </Group>
      </Stack>
    </Section>
  );
}

const decisionColor: Record<Decision, string> = {
  allowed: 'green',
  denied: 'red',
  revoked: 'orange',
  failed: 'yellow',
  policy: 'blue',
};

function Egress({ name, onAllowed }: { name: string; onAllowed: () => void }) {
  const [filter, setFilter] = useState('all');
  const log = usePoll(() => api.egress(name, 2000), 3000, [name]);
  const [busy, run] = useAction();
  const entries: EgressEntry[] = (log.data ?? [])
    .filter((e) => filter === 'all' || e.decision === 'denied' || e.decision === 'revoked')
    .slice(-200)
    .reverse();
  const allow = async (host: string) => {
    await run(() => api.changePolicy(name, { allow: [host] }), `${host} allowed`);
    onAllowed();
    log.refresh();
  };
  return (
    <Section
      title="Egress"
      actions={
        <SegmentedControl
          size="xs"
          value={filter}
          onChange={setFilter}
          data={[
            { label: 'All', value: 'all' },
            { label: 'Denied', value: 'denied' },
          ]}
        />
      }
    >
      {log.error !== undefined && <Alert color="red">{errorMessage(log.error)}</Alert>}
      {log.data && entries.length === 0 && <Text size="sm">Nothing yet.</Text>}
      {entries.length > 0 && (
        <Table.ScrollContainer minWidth={600} maxHeight={420}>
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Time</Table.Th>
                <Table.Th>Decision</Table.Th>
                <Table.Th>Host</Table.Th>
                <Table.Th>Detail</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {entries.map((e, i) => (
                <Table.Tr key={`${e.time}-${i}`}>
                  <Table.Td>
                    <Text size="xs">{new Date(e.time).toLocaleTimeString()}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge size="sm" variant="light" color={decisionColor[e.decision]}>
                      {e.decision}
                    </Badge>
                  </Table.Td>
                  <Table.Td>{e.host}</Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed">
                      {e.detail}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {e.decision === 'denied' && e.host && (
                      <Button size="compact-xs" variant="light" loading={busy} onClick={() => allow(e.host)}>
                        Allow
                      </Button>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}
    </Section>
  );
}
