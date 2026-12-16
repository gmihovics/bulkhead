import { Code, Text } from '@mantine/core';
import { api } from '../api';
import { LogView } from '../components/LogView';
import { Section } from '../components/Section';

export function DaemonLog() {
  return (
    <Section title="Daemon log">
      <Text size="sm" c="dimmed" mb="md">
        Written by a daemon started with <Code>bulkhead daemon start</Code>; <Code>daemon run</Code> logs to its
        terminal instead.
      </Text>
      <LogView load={api.daemonLog} deps={[]} />
    </Section>
  );
}
