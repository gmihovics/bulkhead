import { useEffect, useRef, useState } from 'react';
import { Alert, Code, Group, ScrollArea, SegmentedControl, Switch, Text } from '@mantine/core';
import { errorMessage, usePoll } from '../hooks';

const sizes = ['200', '1000', '5000'];

/** A plain-text log, refreshed every few seconds while following. */
export function LogView({ load, deps }: { load: (lines: number) => Promise<string>; deps: unknown[] }) {
  const [lines, setLines] = useState('200');
  const [follow, setFollow] = useState(true);
  const log = usePoll(() => load(Number(lines)), follow ? 3000 : 0, [lines, ...deps]);
  const viewport = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (follow && viewport.current) viewport.current.scrollTop = viewport.current.scrollHeight;
  }, [log.data, follow]);

  return (
    <>
      <Group mb="xs">
        <SegmentedControl size="xs" data={sizes.map((s) => ({ label: `last ${s}`, value: s }))} value={lines} onChange={setLines} />
        <Switch size="xs" label="Follow" checked={follow} onChange={(e) => setFollow(e.currentTarget.checked)} />
      </Group>
      {log.error !== undefined && <Alert color="red">{errorMessage(log.error)}</Alert>}
      {log.data === '' && <Text c="dimmed">Empty.</Text>}
      {log.data && (
        <ScrollArea h={480} viewportRef={viewport} type="auto">
          <Code block style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
            {log.data}
          </Code>
        </ScrollArea>
      )}
    </>
  );
}
