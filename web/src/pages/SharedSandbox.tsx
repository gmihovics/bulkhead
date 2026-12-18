import { useMemo } from 'react';
import { Alert, Anchor, Button, Group, Text } from '@mantine/core';
import { imports, shareHost } from '../api';
import { useAction, usePoll } from '../hooks';
import { dateTime } from '../format';
import { href, navigate } from '../route';
import { ShareView } from '../components/ShareView';

/** A sandbox someone shared with you, imported from its link. */
export function SharedSandbox({ id }: { id: string }) {
  const list = usePoll(imports.list, 10000, [id]);
  const source = useMemo(() => imports.source(id), [id]);
  const [busy, run] = useAction();
  const imp = list.data?.find((s) => s.id === id);
  const remove = async () => {
    if (await run(() => imports.remove(id), 'removed from this machine')) navigate({ page: 'sandboxes' });
  };
  if (list.data && !imp) {
    return (
      <Alert color="gray" title="Not here anymore">
        It expired or was removed. <Anchor href={href({ page: 'sandboxes' })}>All sandboxes</Anchor>
      </Alert>
    );
  }
  if (!imp) return null;
  const removeButton = (
    <Button size="xs" variant="subtle" color="red" loading={busy} onClick={remove}>
      Remove from this machine
    </Button>
  );
  const revoked = (
    <Alert color="orange" title={`${imp.sandbox} is no longer shared with you`}>
      <Text size="sm">
        {shareHost(imp.base)} revoked it. It stays listed, disabled, until {dateTime(imp.expiresAt)} or until you remove
        it; ask its owner for a new link to continue.
      </Text>
    </Alert>
  );
  return (
    <>
      {imp.revoked ? revoked : <ShareView id={id} source={source} denied={revoked} from={shareHost(imp.base)} />}
      <Group justify="flex-end">{removeButton}</Group>
    </>
  );
}
