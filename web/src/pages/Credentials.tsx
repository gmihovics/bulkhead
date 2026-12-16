import { Alert, Badge, Code, Table, Text } from '@mantine/core';
import { api } from '../api';
import { errorMessage, usePoll } from '../hooks';
import { Section } from '../components/Section';

export function Credentials() {
  const creds = usePoll(api.credentials, 10000);
  return (
    <Section title="Credentials">
      <Text size="sm" c="dimmed" mb="md">
        Credentials are defined in <Code>config.json</Code>. The proxy adds each one's header on requests to its
        host; the value never enters a sandbox. Grant them to sandboxes on the sandbox's page.
      </Text>
      {creds.error !== undefined && <Alert color="red">{errorMessage(creds.error)}</Alert>}
      {creds.data && creds.data.length === 0 && <Text>None configured.</Text>}
      {creds.data && creds.data.length > 0 && (
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>Host</Table.Th>
              <Table.Th>Header</Table.Th>
              <Table.Th>Value from</Table.Th>
              <Table.Th>Available</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {creds.data.map((c) => (
              <Table.Tr key={c.name}>
                <Table.Td>{c.name}</Table.Td>
                <Table.Td>{c.host}</Table.Td>
                <Table.Td>{c.header}</Table.Td>
                <Table.Td>{c.source}</Table.Td>
                <Table.Td>
                  <Badge color={c.available ? 'green' : 'orange'} variant="light">
                    {c.available ? 'yes' : 'no'}
                  </Badge>
                  {c.problem && (
                    <Text size="xs" c="dimmed" maw={360}>
                      {c.problem}
                    </Text>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Section>
  );
}
