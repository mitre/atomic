import os

from app.utility.base_world import BaseWorld
from plugins.atomic.app.atomic_svc import ABILITIES, AtomicService

name = 'Atomic'
description = 'The collection of abilities in the Red Canary Atomic test project'
address = None
access = BaseWorld.Access.RED
data_dir = os.path.join('plugins', 'atomic', 'data')


async def enable(services):
    """Import the Atomic Red Team library at the first start: get the repository and write its abilities. If the folder of the abilities is there, nothing is done.

    :param services: services of Caldera by name, not used here
    """
    # we only ingest data once, and save new abilities in the data/ folder of the plugin
    if ABILITIES not in os.listdir(data_dir):
        atomic_svc = AtomicService()
        await atomic_svc.clone_atomic_red_team_repo()
        await atomic_svc.populate_data_directory()
