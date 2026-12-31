import type * as acorn from "acorn";
import * as acornWalk from "acorn-walk";

type Next = (node: acorn.Node, state: unknown, override?: string) => void;
type Visitor = (node: acorn.Node, state: unknown, next: Next) => void;

/**
 * O acorn-walk passa duas vezes por quase todo nó: uma como "Expression" ou "Statement", outra pelo tipo dele. Aqui a
 * primeira vai direto para a segunda, na mesma ordem. Os achados são os mesmos, com metade das chamadas.
 */
const visitors: Record<string, Visitor> = { ...(acornWalk.base as unknown as Record<string, Visitor>) };
const direct: Visitor = (node, state, next) => visit(node.type, node, state, next);
visitors.Expression = visitors.Statement = direct;

function visit(type: string, node: acorn.Node, state: unknown, next: Next): void {
  const visitor = visitors[type];
  if (!visitor) throw new Error(`No walker function defined for node type ${type}`);
  visitor(node, state, next);
}

/** Cada nó da árvore, dos filhos para os pais, com o tipo pelo qual o acorn-walk chegou nele. */
export function walkFull(root: acorn.Node, callback: (node: acorn.Node, type: string) => void): void {
  let last: acorn.Node | undefined;
  const next: Next = (node, state, type = node.type) => {
    visit(type, node, state, next);
    if (last !== node) { callback(node, type); last = node; }
  };
  next(root, undefined);
}

/** O mesmo, com a lista dos nós que contêm cada um (o próprio é o último). A lista é reaproveitada: não a guarde. */
export function walkAncestors(root: acorn.Node, callback: (node: acorn.Node, ancestors: acorn.Node[]) => void): void {
  const ancestors: acorn.Node[] = [];
  let last: acorn.Node | undefined;
  const next: Next = (node, state, type = node.type) => {
    const isNew = node !== ancestors[ancestors.length - 1];
    if (isNew) ancestors.push(node);
    visit(type, node, state, next);
    if (last !== node) { callback(node, ancestors); last = node; }
    if (isNew) ancestors.pop();
  };
  next(root, undefined);
}
