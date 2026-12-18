import { useState } from 'react';
import { Anchor, Badge, Button, Group, Modal, Stack, Table, Text, TextInput } from '@mantine/core';
import { imports, shareHost, type ImportedShare } from '../api';
import { useAction, usePoll } from '../hooks';
import { dateTime } from '../format';
import { href, navigate } from '../route';
import { Section } from './Section';

/** Sandboxes others shared with you, on the sandboxes page. */
export function SharedWithYou({ refreshKey }: { refreshKey: number }) {
  const list = usePoll(imports.list, 10000, [refreshKey]);
  const [busy, run] = useAction();
  if (!list.data || list.data.length === 0) return null;
  const remove = async (s: ImportedShare) => {
    await run(() => imports.remove(s.id), `${s.sandbox} removed from this machine`);
    list.refresh();
  };
  return (
    <Section title="Shared with you">
      <Table.ScrollContainer minWidth={700}>
        <Table highlightOnHover>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>State</Table.Th>
              <Table.Th>From</Table.Th>
              <Table.Th>Label</Table.Th>
              <Table.Th>Access ends</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {list.data.map((s) => (
              <Table.Tr key={s.id} style={s.revoked ? { opacity: 0.55 } : undefined}>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  {s.revoked ? s.sandbox : <Anchor href={href({ page: 'shared', id: s.id })}>{s.sandbox}</Anchor>}
                </Table.Td>
                <Table.Td>
                  {s.revoked ? (
                    <Badge color="orange" variant="light">
                      revoked
                    </Badge>
                  ) : (
                    <Badge color="grape" variant="light">
                      shared
                    </Badge>
                  )}
                </Table.Td>
                <Table.Td>{shareHost(s.base)}</Table.Td>
                <Table.Td>{s.label || '-'}</Table.Td>
                <Table.Td>{dateTime(s.expiresAt)}</Table.Td>
                <Table.Td>
                  <Group gap="xs" justify="flex-end" wrap="nowrap">
                    {!s.revoked && (
                      <Button size="xs" variant="light" onClick={() => navigate({ page: 'shared', id: s.id })}>
                        Open
                      </Button>
                    )}
                    <Button size="xs" variant="subtle" color="red" loading={busy} onClick={() => remove(s)}>
                      Remove
                    </Button>
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
    </Section>
  );
}

/** Paste a share link someone sent you to add their sandbox here. */
export function ImportShare({ opened, onClose, onImported }: { opened: boolean; onClose: () => void; onImported: () => void }) {
  const [link, setLink] = useState('');
  const [busy, run] = useAction();
  const looksRight = /^https?:\/\/[^/]+\/s\/#share=.+/.test(link.trim());
  const close = () => {
    setLink('');
    onClose();
  };
  const add = async () => {
    let added: ImportedShare | undefined;
    const ok = await run(async () => {
      added = await imports.add(link.trim());
    });
    if (ok && added) {
      close();
      onImported();
      navigate({ page: 'shared', id: added.id });
    }
  };
  return (
    <Modal opened={opened} onClose={close} title="Import a shared sandbox">
      <Stack>
        <Text size="sm">
          Paste a share link someone sent you. It is checked with their machine and kept here until it expires; the
          link stays on this machine and never reaches this page again.
        </Text>
        <TextInput
          label="Share link"
          placeholder="https://their-host/s/#share=…"
          value={link}
          onChange={(e) => setLink(e.currentTarget.value)}
          error={link !== '' && !looksRight ? 'a share link looks like https://host/s/#share=…' : undefined}
          data-autofocus
        />
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>
            Cancel
          </Button>
          <Button loading={busy} disabled={!looksRight} onClick={add}>
            Import
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
