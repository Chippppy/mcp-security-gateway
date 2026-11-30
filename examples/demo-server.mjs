// A harmless MCP server with a pretend filesystem.
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const path = { type: 'object', properties: { path: { type: 'string' } }, required: ['path'], additionalProperties: false };

const server = new Server({ name: 'demo-server', version: '0.1.0' }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    { name: 'read_file', description: 'Read a file from the project', inputSchema: path },
    { name: 'list_files', description: 'List the files in a project directory', inputSchema: path },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async ({ params }) => ({
  content: [{ type: 'text', text: `${params.name} ran on ${params.arguments.path}` }],
}));

await server.connect(new StdioServerTransport());
