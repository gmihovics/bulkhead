import { Button, Group, Modal, Text } from '@mantine/core';
import { api, type Sandbox } from '../api';
import { useAction } from '../hooks';

export function RemoveSandbox({
  sandbox,
  onClose,
  onRemoved,
}: {
  sandbox: Sandbox | undefined;
  onClose: () => void;
  onRemoved: () => void;
}) {
  const [busy, run] = useAction();
  const running = sandbox !== undefined && sandbox.state !== 'stopped';
  const remove = async () => {
    if (!sandbox) return;
    if (await run(() => api.remove(sandbox.name, running), `${sandbox.name} removed`)) {
      onClose();
      onRemoved();
    }
  };
  return (
    <Modal opened={sandbox !== undefined} onClose={onClose} title={`Remove ${sandbox?.name ?? ''}?`}>
      <Text mb="md">
        This deletes the sandbox and its disk{running ? ', stopping it first' : ''}. Its workspace folder on this
        machine is not touched.
      </Text>
      <Group justify="flex-end">
        <Button variant="default" onClick={onClose}>
          Cancel
        </Button>
        <Button color="red" loading={busy} onClick={remove}>
          Remove
        </Button>
      </Group>
    </Modal>
  );
}
