import { useState } from 'react';
import { Button, Checkbox, Group, Modal, MultiSelect, NumberInput, Select, Stack, Switch, TagsInput, TextInput } from '@mantine/core';
import { api } from '../api';
import { useAction, usePoll } from '../hooks';
import { navigate } from '../route';

const namePattern = /^[a-z0-9][a-z0-9_.-]{0,62}$/;

export function CreateSandbox({ opened, onClose, onCreated }: { opened: boolean; onClose: () => void; onCreated: () => void }) {
  const images = usePoll(api.images, 0, [opened]);
  const creds = usePoll(api.credentials, 0, [opened]);
  const [name, setName] = useState('');
  const [image, setImage] = useState<string | null>(null);
  const [workspace, setWorkspace] = useState('');
  const [cpus, setCpus] = useState<number | string>('');
  const [memory, setMemory] = useState<number | string>('');
  const [allow, setAllow] = useState<string[]>([]);
  const [allowAll, setAllowAll] = useState(false);
  const [credentials, setCredentials] = useState<string[] | null>(null); // null: the image's
  const [docker, setDocker] = useState(false);
  const [start, setStart] = useState(true);
  const [busy, run] = useAction();

  const img = images.data?.find((i) => i.name === image);
  const chosenCreds = credentials ?? img?.credentials ?? [];
  const nameError = name !== '' && !namePattern.test(name) ? "lowercase letters, digits, '.', '_' or '-'" : undefined;
  const workspaceError = workspace !== '' && !workspace.startsWith('/') ? 'an absolute path' : undefined;
  const valid = name !== '' && !nameError && image !== null && !workspaceError;

  const reset = () => {
    setName('');
    setImage(null);
    setWorkspace('');
    setCpus('');
    setMemory('');
    setAllow([]);
    setAllowAll(false);
    setCredentials(null);
    setDocker(false);
    setStart(true);
  };

  const create = async () => {
    if (!image) return;
    const ok = await run(async () => {
      await api.create({
        name,
        image,
        workspace: workspace || undefined,
        cpus: typeof cpus === 'number' ? cpus : undefined,
        memoryMiB: typeof memory === 'number' ? memory : undefined,
        docker,
        policy: { allow, allowAll },
        credentials: chosenCreds,
      });
      if (start) await api.start(name);
    }, start ? `${name} created and started` : `${name} created`);
    if (ok) {
      const created = name;
      reset();
      onClose();
      onCreated();
      navigate({ page: 'sandbox', name: created });
    } else {
      onCreated(); // it may exist even if starting failed
    }
  };

  return (
    <Modal opened={opened} onClose={onClose} title="New sandbox" size="lg">
      <Stack>
        <TextInput label="Name" required value={name} onChange={(e) => setName(e.currentTarget.value)} error={nameError} data-autofocus />
        <Select
          label="Image"
          required
          data={images.data?.map((i) => ({ value: i.name, label: `${i.name} (${i.ref})` })) ?? []}
          value={image}
          onChange={(v) => {
            setImage(v);
            setCredentials(null);
          }}
          nothingFoundMessage="No images: build one with bulkhead image build"
        />
        <TextInput
          label="Workspace"
          description="A folder on this machine, mounted at the same path in the sandbox"
          placeholder="/Users/you/code/project"
          value={workspace}
          onChange={(e) => setWorkspace(e.currentTarget.value)}
          error={workspaceError}
        />
        <Group grow>
          <NumberInput label="CPUs" placeholder="default" min={1} max={64} value={cpus} onChange={setCpus} />
          <NumberInput label="Memory (MiB)" placeholder="default" min={512} step={512} value={memory} onChange={setMemory} />
        </Group>
        <TagsInput
          label="Allowed hosts"
          description="Exact hostnames or *.example.com; the defaults from config.json are added"
          value={allow}
          onChange={setAllow}
          disabled={allowAll}
        />
        <Switch label="Allow any public host" checked={allowAll} onChange={(e) => setAllowAll(e.currentTarget.checked)} />
        <MultiSelect
          label="Credentials"
          description={img?.credentials?.length ? `The image asks for: ${img.credentials.join(', ')}` : 'Their hosts are allowed too'}
          data={creds.data?.map((c) => ({ value: c.name, label: `${c.name} (${c.host})` })) ?? []}
          value={chosenCreds}
          onChange={setCredentials}
        />
        <Switch label="Docker inside the sandbox" checked={docker} onChange={(e) => setDocker(e.currentTarget.checked)} />
        <Checkbox label="Start it now" checked={start} onChange={(e) => setStart(e.currentTarget.checked)} />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={!valid} loading={busy} onClick={create}>
            Create
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

