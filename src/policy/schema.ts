import Ajv from 'ajv';
import Ajv2020 from 'ajv/dist/2020';
import addFormats from 'ajv-formats';

export type SchemaCheck = (args: unknown) => string | undefined;

/**
 * Compiles a tool's input schema. Each schema gets its own validator, so one server's
 * "$id" cannot make another tool validate against the wrong schema. Throws if the
 * schema cannot be compiled, and the caller must then block the tool.
 */
export function compileSchema(schema: unknown): SchemaCheck {
  if (typeof schema !== 'object' || schema === null) throw new Error('input schema is not an object');
  const declared = (schema as { $schema?: unknown }).$schema;
  const draft07 = typeof declared === 'string' && declared.includes('draft-07');
  const Engine = draft07 ? Ajv : Ajv2020;
  const ajv = new Engine({ strict: false, validateSchema: false, allErrors: false });
  addFormats(ajv);
  const validate = ajv.compile(schema);
  // An asynchronous validator returns a promise, which would read as "valid".
  if ('$async' in validate) throw new Error('asynchronous schemas are not supported');
  return args =>
    validate(args) === true ? undefined : `arguments do not match the input schema: ${ajv.errorsText(validate.errors)}`;
}
