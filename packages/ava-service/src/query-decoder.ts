import {
  decodeAbiParameters,
  decodeEventLog,
  toEventSelector,
  type Abi,
  type AbiEvent,
  type AbiParameter,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { isBytes32Hex, isObjectRecord, isPlainObject, sameBlockHash } from './chain-policy.ts';

interface CompiledIndexedParam {
  readonly name: string;
  readonly hashed: boolean;
  readonly abiParam: readonly [AbiParameter];
}

interface CompiledEvent {
  readonly name: string;
  readonly indexed: readonly CompiledIndexedParam[];
  readonly indexedParams: readonly AbiParameter[];
  readonly allIndexedStatic: boolean;
  readonly nonIndexed: readonly AbiParameter[];
  readonly nonIndexedNames: readonly string[];
}

export interface DecodedBlockLog {
  readonly source: string;
  readonly address: Address;
  readonly event: string;
  readonly args: Record<string, unknown>;
  argsJson?: string;
  readonly transactionHash: Hex;
  readonly logIndex: number;
}

export interface PendingCaseAttribution {
  readonly address: Address;
  readonly blockHash: Hex;
  readonly args: Record<string, unknown>;
  readonly caseId: bigint;
}

export interface IndexedSource {
  readonly address: Address;
  readonly abi: Abi;
  readonly eventsByTopic: ReadonlyMap<Hex, readonly AbiEvent[]>;
  readonly compiledByTopic: ReadonlyMap<Hex, CompiledEvent>;
  readonly anonymousEvents: readonly AbiEvent[];
  readonly eventNames: ReadonlySet<string>;
  readonly scalarArgs: ReadonlySet<string>;
  readonly scalarArgsByEvent: ReadonlyMap<string, ReadonlySet<string>>;
}

const ARRAY_ABI_TYPE = /^(.*)\[(\d+)?\]$/;
const SCALAR_ABI_TYPE_RE = /^(u?int([0-9]+)?|bytes([0-9]+)?|address|bool|string)$/;
const ARGUMENT_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,99}$/;
const LOG_DATA_HEX = /^0x(?:[0-9a-fA-F]{2})*$/;

function computeValidScalarArgs(events: readonly AbiEvent[], requireInEveryEvent: boolean): ReadonlySet<string> {
  if (events.length === 0) return new Set();
  const typeByName = new Map<string, string | null>();
  const eventCountByName = new Map<string, number>();
  for (const ev of events) {
    const seenInEvent = new Set<string>();
    for (const input of ev.inputs) {
      const name = input.name;
      if (!name || !ARGUMENT_NAME_RE.test(name)) continue;
      if (seenInEvent.has(name)) {
        typeByName.set(name, null);
        continue;
      }
      seenInEvent.add(name);
      eventCountByName.set(name, (eventCountByName.get(name) ?? 0) + 1);
      if (!SCALAR_ABI_TYPE_RE.test(input.type)) {
        typeByName.set(name, null);
        continue;
      }
      const prev = typeByName.get(name);
      if (prev === undefined) {
        typeByName.set(name, input.type);
      } else if (prev !== input.type) {
        typeByName.set(name, null);
      }
    }
  }
  const allowed = new Set<string>();
  for (const [name, type] of typeByName) {
    if (type === null) continue;
    if (requireInEveryEvent && eventCountByName.get(name) !== events.length) continue;
    allowed.add(name);
  }
  return allowed;
}

function compileEvent(event: AbiEvent): CompiledEvent | undefined {
  const seenNames = new Set<string>();
  const indexed: CompiledIndexedParam[] = [];
  const indexedParams: AbiParameter[] = [];
  let allIndexedStatic = true;
  const nonIndexed: AbiParameter[] = [];
  const nonIndexedNames: string[] = [];
  for (const input of event.inputs) {
    if (!input.name || input.name === '__proto__' || seenNames.has(input.name)) return undefined;
    seenNames.add(input.name);
    if (input.indexed) {
      // EVM logs emit keccak256 hashes for indexed dynamic/reference types; viem returns those topics as raw Hex.
      const hashed = input.type === 'string'
        || input.type === 'bytes'
        || input.type === 'tuple'
        || ARRAY_ABI_TYPE.test(input.type);
      if (hashed) allIndexedStatic = false;
      indexed.push({ name: input.name, hashed, abiParam: [input] });
      indexedParams.push(input);
    } else {
      nonIndexed.push(input);
      nonIndexedNames.push(input.name);
    }
  }
  return {
    name: event.name,
    indexed,
    indexedParams,
    allIndexedStatic,
    nonIndexed,
    nonIndexedNames,
  };
}

function normalizeLogArgs(value: unknown): unknown {
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) return value.map(item => (item === undefined ? null : normalizeLogArgs(item)));
  if (isObjectRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      const normalized = normalizeLogArgs(v);
      if (k === '__proto__') {
        Object.defineProperty(out, k, { value: normalized, enumerable: true, writable: true, configurable: true });
      } else {
        out[k] = normalized;
      }
    }
    return out;
  }
  return value;
}

function assignCompiledArg(args: Record<string, unknown>, name: string, value: unknown): void {
  if (value === undefined) return;
  args[name] = typeof value === 'bigint'
    ? value.toString()
    : (typeof value === 'object' && value !== null ? normalizeLogArgs(value) : value);
}

function tryDecodeCompiledEvent(
  compiled: CompiledEvent,
  data: Hex,
  topics: readonly Hex[],
): { eventName: string; args: Record<string, unknown> } | undefined {
  const indexedCount = compiled.indexed.length;
  if (topics.length !== 1 + indexedCount) {
    return undefined;
  }
  const args: Record<string, unknown> = {};
  try {
    if (indexedCount > 1 && compiled.allIndexedStatic) {
      let combined = '0x';
      for (let i = 1; i <= indexedCount; i++) {
        const topic = topics[i];
        if (!topic || topic.length !== 66 || !topic.startsWith('0x')) return undefined;
        combined += topic.slice(2);
      }
      const decodedTopics = decodeAbiParameters(compiled.indexedParams, combined as Hex);
      for (let i = 0; i < indexedCount; i++) {
        assignCompiledArg(args, compiled.indexed[i]!.name, decodedTopics[i]);
      }
    } else {
      for (let i = 0; i < indexedCount; i++) {
        const topic = topics[i + 1];
        if (!topic) return undefined;
        const param = compiled.indexed[i]!;
        const value = param.hashed ? topic : decodeAbiParameters(param.abiParam, topic)[0];
        assignCompiledArg(args, param.name, value);
      }
    }
    if (compiled.nonIndexed.length > 0) {
      if (!data || data === '0x') return undefined;
      const decodedData = decodeAbiParameters(compiled.nonIndexed, data);
      for (let i = 0; i < compiled.nonIndexed.length; i++) {
        assignCompiledArg(args, compiled.nonIndexedNames[i]!, decodedData[i]);
      }
    }
  } catch {
    return undefined;
  }
  return {
    eventName: compiled.name,
    args,
  };
}

const MAX_ABI_PARAM_DEPTH = 8;

/** Return true when value is a well-formed ABI parameter object within bounded tuple nesting depth. */
export function isValidAbiParameter(param: unknown, depth = 0): param is Record<string, unknown> {
  if (depth > MAX_ABI_PARAM_DEPTH || !isPlainObject(param)) return false;
  if (typeof param.type !== 'string' || param.type.length === 0) return false;
  if (param.name !== undefined && typeof param.name !== 'string') return false;
  if (param.indexed !== undefined && typeof param.indexed !== 'boolean') return false;
  if (param.components !== undefined) {
    if (!Array.isArray(param.components)) return false;
    for (let i = 0; i < param.components.length; i += 1) {
      if (!Object.hasOwn(param.components, i) || !isValidAbiParameter(param.components[i], depth + 1)) {
        return false;
      }
    }
  }
  return true;
}

/** Return true when value is a dense array of valid ABI parameter objects. */
export function isValidAbiInputs(inputs: unknown): inputs is readonly Record<string, unknown>[] {
  if (!Array.isArray(inputs)) return false;
  for (let i = 0; i < inputs.length; i += 1) {
    if (!Object.hasOwn(inputs, i) || !isValidAbiParameter(inputs[i], 0)) {
      return false;
    }
  }
  return true;
}

function stripAbiParameterInternalType(param: unknown): unknown {
  if (!isObjectRecord(param)) return param;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(param)) {
    if (key === 'internalType' || key === '__proto__') continue;
    out[key] = key === 'components' && Array.isArray(value)
      ? value.map(stripAbiParameterInternalType)
      : value;
  }
  return out;
}

export function normalizeEventAbi(abi: readonly unknown[]): Abi {
  return abi
    .filter((item): item is Record<string, unknown> =>
      isPlainObject(item) && item.type === 'event' && typeof item.name === 'string' && isValidAbiInputs(item.inputs))
    .map(event => {
      const out: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(event)) {
        if (key === '__proto__') continue;
        out[key] = key === 'inputs'
          ? (value as unknown[]).map(stripAbiParameterInternalType)
          : value;
      }
      return out;
    }) as unknown as Abi;
}

export function indexSourceEvents(source: { address: Address; abi: Abi }): IndexedSource {
  const eventsByTopic = new Map<Hex, AbiEvent[]>();
  const anonymousEvents: AbiEvent[] = [];
  const allEvents: AbiEvent[] = [];
  const eventsByName = new Map<string, AbiEvent[]>();
  for (const item of source.abi) {
    if (item.type !== 'event') continue;
    allEvents.push(item);
    let byName = eventsByName.get(item.name);
    if (!byName) { byName = []; eventsByName.set(item.name, byName); }
    byName.push(item);
    if (item.anonymous) {
      anonymousEvents.push(item);
      continue;
    }
    const selector = toEventSelector(item).toLowerCase() as Hex;
    const bucket = eventsByTopic.get(selector);
    if (bucket) bucket.push(item);
    else eventsByTopic.set(selector, [item]);
  }
  const compiledByTopic = new Map<Hex, CompiledEvent>();
  for (const [selector, events] of eventsByTopic) {
    if (events.length !== 1) continue;
    const compiled = compileEvent(events[0]!);
    if (compiled) compiledByTopic.set(selector, compiled);
  }
  const scalarArgs = computeValidScalarArgs(allEvents, false);
  const scalarArgsByEvent = new Map<string, ReadonlySet<string>>();
  for (const [eventName, events] of eventsByName) {
    scalarArgsByEvent.set(eventName, computeValidScalarArgs(events, true));
  }
  return {
    address: source.address,
    abi: source.abi,
    eventsByTopic,
    compiledByTopic,
    anonymousEvents,
    eventNames: new Set(eventsByName.keys()),
    scalarArgs,
    scalarArgsByEvent,
  };
}

export function isValidScalarArgument(
  source: IndexedSource | undefined,
  name: string,
  event?: string,
): boolean {
  const allowed = event === undefined ? source?.scalarArgs : source?.scalarArgsByEvent.get(event);
  return Boolean(allowed?.has(name));
}

export function decodeBlockLogsSync(
  blockNumber: bigint,
  blockHash: Hex,
  logs: Awaited<ReturnType<PublicClient['getLogs']>>,
  sourceMap: Map<string, [string, IndexedSource]>,
  caseItems: PendingCaseAttribution[],
): DecodedBlockLog[] {
  const parsed: DecodedBlockLog[] = [];
  for (const log of logs) {
    if (
      !log
      || log.removed
      || !sameBlockHash(log.blockHash, blockHash)
      || log.blockNumber !== blockNumber
      || typeof log.logIndex !== 'number'
      || !Number.isSafeInteger(log.logIndex)
      || log.logIndex < 0
      || !isBytes32Hex(log.transactionHash)
      || typeof log.address !== 'string'
      || typeof log.data !== 'string'
      || !LOG_DATA_HEX.test(log.data)
      || !Array.isArray(log.topics)
      || log.topics.length > 4
    ) {
      throw new Error('inconsistent RPC log identity');
    }
    for (let i = 0; i < log.topics.length; i += 1) {
      if (!isBytes32Hex(log.topics[i])) {
        throw new Error('inconsistent RPC log identity');
      }
    }
    const entry = sourceMap.get(log.address) ?? sourceMap.get(log.address.toLowerCase());
    if (!entry) throw new Error('unexpected event source');
    const [sourceName, source] = entry;
    const rawTopic0 = log.topics[0];
    const topic0 = rawTopic0 ? (rawTopic0.toLowerCase() as Hex) : undefined;
    const compiled = topic0 ? source.compiledByTopic.get(topic0) : undefined;
    let eventName: string;
    let args: Record<string, unknown>;
    const fastResult = compiled ? tryDecodeCompiledEvent(compiled, log.data, log.topics) : undefined;
    if (fastResult !== undefined) {
      eventName = fastResult.eventName;
      args = fastResult.args;
    } else {
      const topicEvents = topic0 ? source.eventsByTopic.get(topic0) : undefined;
      if (topicEvents === undefined && source.anonymousEvents.length === 0) {
        // ABIs may intentionally omit unrelated public or anonymous LOG0 events.
        continue;
      }
      try {
        let result: ReturnType<typeof decodeEventLog>;
        if (topicEvents !== undefined) {
          try {
            result = decodeEventLog({ abi: topicEvents, data: log.data, topics: log.topics, strict: true });
          } catch (error) {
            if (source.anonymousEvents.length === 0) throw error;
            try {
              result = decodeEventLog({ abi: source.anonymousEvents, data: log.data, topics: log.topics, strict: true });
            } catch (fallbackError) {
              if (fallbackError instanceof Error && fallbackError.name === 'AbiEventSignatureNotFoundError') throw error;
              throw fallbackError;
            }
          }
        } else {
          result = decodeEventLog({ abi: source.anonymousEvents, data: log.data, topics: log.topics, strict: true });
        }
        eventName = result.eventName!;
        args = normalizeLogArgs(result.args ?? {}) as Record<string, unknown>;
      } catch (error) {
        // ABIs may intentionally omit unrelated public events.
        if (error instanceof Error && error.name === 'AbiEventSignatureNotFoundError') continue;
        throw error;
      }
    }
    if (sourceName === 'corrections' && eventName === 'CaseAccepted') {
      caseItems.push({ address: source.address, blockHash, args, caseId: BigInt(String(args.caseId)) });
    }
    parsed.push({
      source: sourceName, address: source.address, event: eventName, args,
      transactionHash: log.transactionHash, logIndex: log.logIndex,
    });
  }
  return parsed;
}
