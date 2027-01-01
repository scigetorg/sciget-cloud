"""Exercise the configured spawner form without importing the Hub runtime."""

import ast
import inspect
from html import escape
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


def spawner_class():
    values = yaml.safe_load((ROOT / 'charts/jupyter/values.yaml').read_text())
    tree = ast.parse(values['jupyterhub']['hub']['extraConfig']['friendly-errors'])
    methods = [next(node for node in ast.walk(tree)
                    if isinstance(node, ast.AsyncFunctionDef) and node.name == name)
               for name in ('_resolved_profile_list', 'get_options_form', 'load_user_options')]

    class BaseSpawner:
        async def get_options_form(self):
            return '<form>profile choices</form>'

        async def load_user_options(self):
            self.loaded_options = dict(self.user_options)

    # Keep the real method in a class so its zero-argument super() works.
    cls = ast.ClassDef(name='ConfiguredSpawner', bases=[ast.Name(id='BaseSpawner', ctx=ast.Load())],
                       keywords=[], body=methods, decorator_list=[])
    module = ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[]))
    namespace = {'BaseSpawner': BaseSpawner, 'escape': escape, 'inspect': inspect}
    exec(compile(module, str(ROOT / 'charts/jupyter/values.yaml'), 'exec'), namespace)
    return namespace['ConfiguredSpawner']


class SpawnFormTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.spawner = spawner_class()()
        self.spawner.workspace_stop_reason = None
        self.spawner.profile_list = [{'display_name': 'Default Environment'}]
        self.spawner.user_options = {}

        async def no_notice():
            return None

        self.spawner._home_resize_notice = no_notice

    async def test_only_profile_starts_without_chooser(self):
        self.assertEqual(await self.spawner.get_options_form(), '')

    async def test_oom_notice_still_requires_acknowledgement(self):
        self.spawner.workspace_stop_reason = 'memory'
        form = await self.spawner.get_options_form()
        self.assertIn('Your last workspace ran out of memory.', form)
        self.assertNotIn('profile choices', form)
        self.assertNotIn('larger environment', form)

    async def test_unconfirmed_stop_does_not_suggest_memory_is_the_cause(self):
        self.spawner.workspace_stop_reason = 'interrupted'
        form = await self.spawner.get_options_form()
        self.assertIn('stopped unexpectedly', form)
        self.assertNotIn('memory', form)

    async def test_storage_notice_is_retained_and_escaped(self):
        async def notice():
            return {'previous_size': '50Gi', 'new_size': '70Gi', 'usage_percent': '<95>'}

        self.spawner._home_resize_notice = notice
        form = await self.spawner.get_options_form()
        self.assertIn('from 50Gi to 70Gi', form)
        self.assertIn('&lt;95&gt;', form)
        self.assertNotIn('profile choices', form)

    async def test_multiple_profiles_keep_chooser(self):
        self.spawner.profile_list *= 2
        self.assertEqual(await self.spawner.get_options_form(), '<form>profile choices</form>')

    async def test_profile_with_suboptions_keeps_chooser(self):
        self.spawner.profile_list[0]['profile_options'] = {'image': {'choices': {}}}
        self.assertEqual(await self.spawner.get_options_form(), '<form>profile choices</form>')

    async def test_removed_profile_is_replaced_with_only_default(self):
        self.spawner.user_options = {'profile': 'shared-nvidia-gpu-environment',
                                     'profile-option-old--image': 'large', 'custom': 'keep'}
        await self.spawner.load_user_options()
        self.assertEqual(self.spawner.loaded_options, {'custom': 'keep'})

    async def test_multiple_profiles_preserve_saved_selection(self):
        self.spawner.profile_list *= 2
        self.spawner.user_options = {'profile': 'medium-environment'}
        await self.spawner.load_user_options()
        self.assertEqual(self.spawner.loaded_options, {'profile': 'medium-environment'})

    async def test_callable_profile_list_keeps_upstream_behavior(self):
        self.spawner.profile_list = lambda spawner: []
        self.assertEqual(await self.spawner.get_options_form(), '<form>profile choices</form>')


if __name__ == '__main__':
    unittest.main()
