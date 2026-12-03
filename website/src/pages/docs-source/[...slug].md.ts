import { getCollection } from 'astro:content';
import type { APIRoute, GetStaticPaths } from 'astro';

export const getStaticPaths: GetStaticPaths = async () =>
  (await getCollection('docs')).map((entry) => ({
    params: { slug: entry.id },
    props: { markdown: entry.body ?? '' },
  }));
export const GET: APIRoute = ({ props }) =>
  new Response(String(props.markdown), {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
