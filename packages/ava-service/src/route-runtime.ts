import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { PublicClient } from 'viem';
import type { AvaSdk } from '@ava-protocol/sdk';
import type { AvaQuery } from './query.ts';
import type { WorkQueue } from './work-queue.ts';

/** Shared route registration dependencies passed from buildAvaService to extracted route modules. */
export interface ServiceRouteRuntime {
  readonly app: FastifyInstance;
  readonly client: PublicClient;
  readonly sdk: AvaSdk;
  readonly query: AvaQuery;
  readonly recordQueryWork: WorkQueue;
  readonly positiveIdParamsSchema: Record<string, unknown>;
  readonly admittedQuery: <T>(
    request: FastifyRequest,
    reply: FastifyReply,
    work: WorkQueue,
    operation: (signal: AbortSignal) => Promise<T>,
  ) => Promise<T>;
  readonly readSnapshot: <T>(read: () => Promise<T>, signal: AbortSignal) => Promise<T>;
}
