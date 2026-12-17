<?php

namespace Shield;

use RuntimeException;

/** Shield on a node could not be asked: not configured, unreachable or refusing the panel. */
class NodeUnavailable extends RuntimeException {}
