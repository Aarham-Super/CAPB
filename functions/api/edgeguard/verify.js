import { onRequest as verifyWithEdgeGuard } from '../../worker.js';

export async function onRequest(context) {
  return verifyWithEdgeGuard(context);
}
