# Code Smells & Structural Quality Reference

## 1. Overview & Analysis Principles
Code smells are observable structural characteristics in source code that indicate deeper design flaws, technical debt, or decay in maintainability. While code smells do not necessarily constitute bugs, their presence degrades software evolvability, increases bug incidence, inflates testing costs, and obscures security vulnerabilities. This document provides a taxonomy of code smells, metric thresholds, AST detection criteria, and refactoring strategies designed for automated AI code review agents and RAG-based code quality inspection.

---

## 2. Bloaters
Bloaters are code constructs, functions, or classes that have accumulated responsibilities and bulk over time, becoming unwieldy to understand, test, and maintain.

### 2.1 Long Method
- **Description:** A method or function that has expanded to perform too many operations, spanning multiple levels of abstraction.
- **Why It's Problematic:** High cognitive load, difficult to unit test completely, prone to variable reuse bugs, and hides duplicate logic that cannot be reused elsewhere.
- **Detection Criteria:**
  - Method line count exceeding **30–50 executable lines** (excluding comments/whitespace).
  - High local variable count (> 8 local variables).
  - Multiple distinct phases indicated by internal blank line blocks or explanatory inline comments.
- **Refactoring Strategy:**
  - **Extract Method:** Isolate cohesive sub-blocks into well-named private helper methods.
  - **Replace Temp with Query:** Eliminate intermediate variables that store calculated results by extracting query methods.
  - **Decompose Conditional:** Extract condition predicates and branch bodies into dedicated methods.

### 2.2 Large Class (God Class / Blob)
- **Description:** A class that attempts to manage too many disparate responsibilities, accumulating dozens of fields, methods, and dependencies.
- **Why It's Problematic:** Directly violates the Single Responsibility Principle (SRP). Changes by multiple developers produce merge conflicts, and the class exhibits high coupling across the entire codebase.
- **Detection Criteria:**
  - Class size exceeding **300–500 lines of code**.
  - More than **15–20 public methods** or more than **10 instance fields**.
  - Low Cohesion of Methods (LCOM) score; distinct groups of methods accessing disjoint subsets of fields.
- **Refactoring Strategy:**
  - **Extract Class:** Group related fields and methods into new cohesive domain classes.
  - **Extract Subclass:** If portions of behavior apply only under certain modes or states.
  - **Extract Interface:** Define focused interfaces for different consumer clients.

### 2.3 Primitive Obsession
- **Description:** Relying exclusively on primitive data types (integers, strings, floats, generic maps) to represent domain concepts (e.g. currency amounts, email addresses, phone numbers, IP addresses, coordinates).
- **Why It's Problematic:** Domain rules, formatting logic, and validation routines get duplicated wherever the primitive is handled. Lack of type safety enables silent bugs (e.g. passing a `customerId` where an `orderId` was expected).
- **Detection Criteria:**
  - Repetitive regex validation or formatting logic applied to raw `String` variables across multiple layers.
  - Methods accepting multiple `String` or `int` parameters representing domain entities.
  - Extensive use of generic associative arrays or maps (`Map<String, Object>`) instead of typed schemas or value objects.
- **Refactoring Strategy:**
  - **Replace Data Value with Object:** Wrap primitives in dedicated immutable Value Objects (e.g., `EmailAddress`, `Money`, `CurrencyCode`).
  - **Introduce Type-Safe Enum:** Replace primitive string/int status codes with enumerated types.

### 2.4 Long Parameter List
- **Description:** A method or constructor requiring a large number of parameters.
- **Why It's Problematic:** Hard to read, highly susceptible to argument transposition errors (especially with adjacent arguments of the same type), and tightly couples callers to the internal implementation details of the callee.
- **Detection Criteria:**
  - Parameter count strictly **greater than 3 or 4 parameters**.
  - Consecutive arguments sharing identical primitive types (e.g., `(String a, String b, String c)`).
- **Refactoring Strategy:**
  - **Introduce Parameter Object:** Group related parameters into a dedicated data structure, DTO, or record.
  - **Preserve Whole Object:** Pass an existing domain object instead of extracting individual properties to pass individually.
  - **Builder Pattern:** For constructors with multiple optional configuration parameters.

### 2.5 Data Clumps
- **Description:** Distinct groups of variables or parameters that repeatedly appear together across multiple classes, method signatures, or data structures (e.g., `city`, `state`, `zipCode` or `startDate`, `endDate`).
- **Why It's Problematic:** Signal of a missing domain concept; changes to one attribute require synchronizing edits across every clump instance.
- **Detection Criteria:**
  - Three or more fields/parameters occurring together in two or more unrelated classes or methods.
- **Refactoring Strategy:**
  - **Extract Class:** Unify the clump into a single cohesive class or record (e.g., `Address`, `DateRange`).

---

## 3. Object-Orientation Abusers
These smells arise when code fails to leverage core object-oriented capabilities such as polymorphism, inheritance, and encapsulation.

### 3.1 Switch Statements (Conditional Complexity)
- **Description:** Extensive `switch` statements, `case` statements, or cascading `if-else-if` chains checking object types or status flags to select behavior.
- **Why It's Problematic:** Violates the Open/Closed Principle (OCP). Adding a new type requires locating and updating every switch statement across the codebase; missing a branch causes runtime bugs.
- **Detection Criteria:**
  - `switch` or `match` blocks evaluating an enum, type string, or `instanceof` check.
  - Duplicate switch structures switching on the identical attribute in multiple files.
- **Refactoring Strategy:**
  - **Replace Conditional with Polymorphism:** Extract an abstract method onto a common base class or interface and implement specialized behaviors in subclasses.
  - **Replace Type Code with Strategy/State:** Inject a strategy object implementing the varying algorithm.

### 3.2 Refused Bequest
- **Description:** A subclass inherits methods and properties from a parent class but does not use them, or overrides inherited methods to throw `UnsupportedOperationException`.
- **Why It's Problematic:** Violates the Liskov Substitution Principle (LSP). Clients expecting the base class contract experience unexpected runtime exceptions when passed the subclass.
- **Detection Criteria:**
  - Subclass overriding methods solely to throw exceptions or return `null`/empty values.
  - Subclass using only a tiny fraction of inherited state/behavior.
- **Refactoring Strategy:**
  - **Replace Inheritance with Delegation:** Convert the subclass relationship to composition; hold an instance of the former superclass as a delegate.
  - **Push Down Method / Field:** Move unneeded members down the hierarchy to the specific subclasses that actually require them.

### 3.3 Alternative Classes with Different Interfaces
- **Description:** Two or more classes perform virtually identical conceptual roles or algorithms but expose completely different method names, signatures, or conventions.
- **Why It's Problematic:** Leads to redundant maintenance, confusion for API consumers, and inhibits polymorphism.
- **Detection Criteria:**
  - Multiple classes with identical underlying dependencies or algorithmic steps but disparate public signatures.
- **Refactoring Strategy:**
  - **Rename Methods:** Align method signatures across the classes.
  - **Extract Interface / Superclass:** Standardize common operations under a shared contract.
  - **Adapter Pattern:** Wrap one of the classes in an adapter matching the target interface.

### 3.4 Temporary Field
- **Description:** An instance field that is set and used only under specific conditions or during a single method execution, remaining `null` or uninitialized the rest of the time.
- **Why It's Problematic:** Creates confusing class state; developers cannot tell if a field is safely accessible at any given point in the lifecycle.
- **Detection Criteria:**
  - Fields initialized inside a specific method rather than constructors.
  - Fields accompanied by boolean flags like `isInitialized` or checked for `null` before every operation.
- **Refactoring Strategy:**
  - **Extract Class:** Move the temporary field and the methods that operate on it into a dedicated auxiliary class.
  - **Introduce Null Object:** Replace null-checked fields with a predictable default implementation.

---

## 4. Change Preventers
These smells hinder modification and extension by forcing developers to edit multiple files or touch unrelated code for a single conceptual change.

### 4.1 Divergent Change
- **Description:** A single class that has to be modified in different ways in response to completely unrelated external requirements (e.g. changing database schema, modifying UI layout, and altering financial calculation formulas all require editing the same class).
- **Why It's Problematic:** Indicates poor separation of concerns. Violates SRP and creates high regression risk.
- **Detection Criteria:**
  - Git commit history showing a class modified for varied, orthogonal Jira tickets or feature areas.
- **Refactoring Strategy:**
  - **Split by Responsibility (Extract Class):** Divide the class according to the axes of change (e.g., separate presentation, persistence, and business logic).

### 4.2 Shotgun Surgery
- **Description:** A single conceptual change forces many small, coordinated edits across dozens of different classes and modules.
- **Why It's Problematic:** Highly error-prone; forgetting to update even one affected class introduces silent bugs or inconsistencies.
- **Detection Criteria:**
  - Git commits modifying one line or small blocks across 10+ distinct files simultaneously.
- **Refactoring Strategy:**
  - **Move Method / Move Field:** Consolidate related behaviors into a single home class.
  - **Inline Class:** Merge overly fragmented classes into a unified component.

### 4.3 Parallel Inheritance Hierarchies
- **Description:** Every time a new subclass is created in one inheritance hierarchy, a corresponding subclass must also be created in an associated hierarchy (e.g., adding `SubClassX` requires adding `SubClassXView` or `SubClassXController`).
- **Why It's Problematic:** Doubles the cognitive and maintenance burden of extending class structures.
- **Detection Criteria:**
  - Two class hierarchies with prefix/suffix mirroring (`[Feature]Model` and `[Feature]Presenter`).
- **Refactoring Strategy:**
  - **Move Method / Field:** Refer to instances of one hierarchy directly from the other; collapse one hierarchy using composition or lambda delegates.

---

## 5. Dispensables
Dispensables represent unnecessary code, classes, or documentation that add maintenance friction without delivering value.

### 5.1 Dead Code
- **Description:** Variables, parameters, private methods, or classes that are never executed, referenced, or tested.
- **Why It's Problematic:** Clutters reading comprehension, distracts reviewers, and increases compilation/packaging overhead.
- **Detection Criteria:**
  - Private methods with zero callers across the codebase.
  - Local variables assigned but never read.
  - Unreachable statements following unconditional `return`, `throw`, or `break`.
- **Refactoring Strategy:**
  - **Safe Deletion:** Purge dead code immediately; version control preserves historical reference if ever needed.

### 5.2 Speculative Generality ("YAGNI" Violations)
- **Description:** Over-engineered interfaces, abstract classes, parameter hooks, and configuration layers created to support theoretical future requirements that do not currently exist.
- **Why It's Problematic:** Increases mental overhead, indirection, and testing surface without delivering tangible utility.
- **Detection Criteria:**
  - Interfaces implemented by only a single concrete class with no realistic alternative implementations.
  - Method parameters that are always passed as default or unused values.
- **Refactoring Strategy:**
  - **Collapse Hierarchy:** Merge superfluous interfaces or abstract classes into the concrete implementation.
  - **Inline Class / Remove Parameter:** Eliminate unused parameters and boilerplate abstractions.

### 5.3 Lazy Class (Freeloader)
- **Description:** A class that does too little work to justify its maintenance overhead, often functioning as an empty wrapper or forwarding stub.
- **Why It's Problematic:** Increases the number of files and structural indirection without encapsulating meaningful business value.
- **Detection Criteria:**
  - Classes containing fewer than 2 methods with trivial passthroughs.
- **Refactoring Strategy:**
  - **Inline Class:** Fold its methods and fields into the calling or client class.

### 5.4 Duplicate Code
- **Description:** Identical or near-identical code structures appearing in two or more locations.
- **Why It's Problematic:** The quintessential maintenance hazard. Bug fixes applied to one copy are invariably missed in other copies.
- **Detection Criteria:**
  - Exact token match blocks exceeding 6–10 lines.
  - Structurally identical algorithms differing only in variable names.
- **Refactoring Strategy:**
  - **Extract Method:** Consolidate duplicate blocks into a single shared function.
  - **Pull Up Method:** If duplicates exist in sibling subclasses, move the method up to their shared superclass.
  - **Form Template Method:** If algorithms share overall structure but differ in minor steps, apply the Template Method pattern.

### 5.5 Comments as Deodorant (Excessive Comments)
- **Description:** Lengthy explanatory comments written to rationalize convoluted, poorly named, or deeply nested code.
- **Why It's Problematic:** Comments often lie as code evolves; they mask the underlying need to refactor messy implementations.
- **Detection Criteria:**
  - Comments explaining *what* basic code is doing rather than *why* a business rule exists.
  - Comments immediately preceding complex multi-line boolean expressions or large blocks.
- **Refactoring Strategy:**
  - **Extract Method:** Replace comment blocks with an extracted method whose descriptive name explains the operation.
  - **Rename Variable / Symbol:** Make code self-documenting.

---

## 6. Couplers
Couplers represent anti-patterns of excessive inter-class communication and disregard for encapsulation.

### 6.1 Feature Envy
- **Description:** A method in Class A accesses the fields and methods of Class B far more frequently than its own.
- **Why It's Problematic:** Demonstrates misassigned responsibility; breaks cohesion and makes Class A overly fragile to internal changes in Class B.
- **Detection Criteria:**
  - Method invoking getters/properties on an external object 4+ times while rarely accessing `this` or `self`.
- **Refactoring Strategy:**
  - **Move Method:** Move the method (or the relevant extracted portion) to the class whose data it primarily manipulates.

### 6.2 Inappropriate Intimacy
- **Description:** Two classes maintain excessive mutual knowledge of each other’s internal fields, private methods, or package-private data structures.
- **Why It's Problematic:** Destroys encapsulation; neither class can be tested, refactored, or reused independently.
- **Detection Criteria:**
  - Bidirectional dependencies where Class A directly touches non-public members or internal collections of Class B.
- **Refactoring Strategy:**
  - **Move Method / Move Field:** Shift members to enforce one-way encapsulation.
  - **Encapsulate Collection:** Return unmodifiable views or hide collections behind domain query methods.

### 6.3 Message Chains (Law of Demeter Violations)
- **Description:** Code structured as a long chain of navigation calls: `a.getB().getC().getD().execute()`.
- **Why It's Problematic:** The client becomes tightly coupled to the entire navigational topology and internal object graph. Any intermediate change breaks the client.
- **Detection Criteria:**
  - Method invocations chaining 3 or more object accessors sequentially.
- **Refactoring Strategy:**
  - **Hide Delegate:** Introduce a delegating method on the immediate dependency: `a.executeOnD()`.
  - **Extract Method:** Pass the desired target directly to the client.

### 6.4 Middle Man
- **Description:** A class where the majority of methods simply delegate calls to another class without performing any additional work, filtering, or transformation.
- **Why It's Problematic:** Superfluous layer of indirection that adds indirection overhead without providing encapsulation.
- **Detection Criteria:**
  - Over 50% of public methods in a class consist solely of single-line delegations (`return this.target.method()`).
- **Refactoring Strategy:**
  - **Remove Middle Man:** Allow clients to talk directly to the underlying service or delegate.

---

## 7. Complexity Metrics & Thresholds

Static analysis uses quantitative software metrics to flag complex modules before code reviews.

### 7.1 Cyclomatic Complexity (McCabe)
- **Definition:** Measures the number of linearly independent paths through program source code:
  $$M = E - N + 2P$$
  *(Where $E$ = edges in control flow graph, $N$ = nodes, $P$ = connected components).*
  Effectively calculated as: $1 + \text{decision points}$ (`if`, `while`, `for`, `case`, `&&`, `||`, `? :`).
- **Thresholds:**
  - **1 – 10:** Simple, low risk, high testability. (Target)
  - **11 – 20:** Moderate complexity, moderate risk; requires comprehensive unit test suites.
  - **21 – 50:** High complexity, high risk; must be scheduled for refactoring.
  - **50+:** Extreme complexity, un-testable; reject in code review.

### 7.2 Cognitive Complexity (SonarSource)
- **Definition:** Assesses how difficult code is for a human developer to mentally comprehend. Unlike cyclomatic complexity, it penalizes:
  - Nested control structures incrementally (+1 for each level of nesting).
  - Disruptions to linear flow (`break`, `continue`, recursion).
- **Thresholds:**
  - Method Cognitive Complexity **> 15** should trigger automated review failure.

### 7.3 Nesting Depth
- **Definition:** The maximum depth of nested control structures (`if`, `for`, `while`, `try`) within a single function.
- **Threshold:** Maximum allowable depth is **3 to 4 levels**.
- **Refactoring:** Apply **Guard Clauses** and return early to flatten nesting trees.

### 7.4 Method Length & Signature Limits
- **Executable Lines per Method:** Recommended <= 30; Hard Limit = 60.
- **Parameters per Method:** Recommended <= 3; Hard Limit = 5.
- **Return Statements per Method:** Recommended <= 3; avoid scattered returns inside deeply nested structures.

---

## 8. Static Analysis Detection Heuristics Table

| Code Smell | Metric / AST Pattern | Severity | Primary Refactoring Action |
| :--- | :--- | :--- | :--- |
| **Long Method** | Executable lines > 50 or Cyclomatic Complexity > 10 | Medium | Extract Method, Decompose Conditional |
| **Large Class** | Lines > 400 or Methods > 20 | High | Extract Class, Extract Interface |
| **Primitive Obsession** | Repeated string validation / primitives representing IDs/money | Low/Medium | Replace Data Value with Value Object |
| **Long Parameter List** | Argument count > 4 | Medium | Introduce Parameter Object |
| **Data Clumps** | >= 3 variables co-occurring in >= 2 signatures | Medium | Extract Class / Record |
| **Switch Statements** | Branch count > 5 on type codes | Medium | Replace Conditional with Polymorphism |
| **Refused Bequest** | Subclass overrides method with `throw UnsupportedOperation` | High | Replace Inheritance with Delegation |
| **Feature Envy** | Method calls external instance methods > 3x more than own | Medium | Move Method |
| **Message Chains** | Dot call depth > 3 (`a.b().c().d()`) | Low/Medium | Hide Delegate |
| **Deep Nesting** | Indentation / block depth > 4 | High | Guard Clauses, Early Return |
| **Dead Code** | Unreferenced private methods / unused variables | Low | Safe Delete |
