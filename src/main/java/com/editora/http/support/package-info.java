/**
 * Copies of the few Editora helpers the {@code .http} engine needs (process launching, atomic writes, Node
 * discovery, messages), so the engine runs outside the editor. Each keeps Editora's class name and behaviour;
 * only the package differs.
 */
@NullMarked
package com.editora.http.support;

import org.jspecify.annotations.NullMarked;
