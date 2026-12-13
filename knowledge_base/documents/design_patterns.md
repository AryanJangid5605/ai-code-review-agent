# Design Patterns, Anti-Patterns & SOLID Principle Violations

A comprehensive reference for detecting design issues, anti-patterns, and principle violations in Python and Java codebases.

---

## 1. SOLID Principle Violations

### 1.1 Single Responsibility Principle (SRP) Violations

**Description:** A class or module has more than one reason to change. It handles multiple unrelated responsibilities.

**Detection Heuristics:**
- Class has more than 300 lines of code
- Class has more than 10 public methods
- Class name contains "And" or "Manager" or "Handler" with many unrelated methods
- Methods within a class operate on completely different data domains
- Class imports from many unrelated modules

**Common Patterns (Python):**
```python
# VIOLATION: Class handles both user data and email sending
class UserManager:
    def create_user(self, name, email):
        # database logic
        pass
    def delete_user(self, user_id):
        # database logic
        pass
    def send_welcome_email(self, user):
        # email logic
        pass
    def generate_report(self, users):
        # reporting logic
        pass
```

**Common Patterns (Java):**
```java
// VIOLATION: God class handling multiple concerns
public class OrderService {
    public void createOrder(Order order) { /* DB logic */ }
    public void sendConfirmationEmail(Order order) { /* Email logic */ }
    public void generateInvoicePDF(Order order) { /* PDF logic */ }
    public void updateInventory(Order order) { /* Inventory logic */ }
    public void processPayment(Order order) { /* Payment logic */ }
}
```

**Refactoring Strategy:**
- Extract each responsibility into its own class
- Use composition to coordinate between classes
- Apply the Facade pattern if a unified interface is needed

---

### 1.2 Open/Closed Principle (OCP) Violations

**Description:** Code requires modification (rather than extension) to add new behavior.

**Detection Heuristics:**
- Long if/elif chains or switch statements that check object type
- Functions that need modification every time a new type/variant is added
- Hardcoded type checks using isinstance() or getClass()

**Common Patterns (Python):**
```python
# VIOLATION: Must modify function for each new shape
def calculate_area(shape):
    if shape.type == "circle":
        return 3.14 * shape.radius ** 2
    elif shape.type == "rectangle":
        return shape.width * shape.height
    elif shape.type == "triangle":
        return 0.5 * shape.base * shape.height
    # Must add new elif for every new shape
```

**Common Patterns (Java):**
```java
// VIOLATION: Switch on type
public double calculateDiscount(String customerType, double amount) {
    switch (customerType) {
        case "regular": return amount * 0.05;
        case "premium": return amount * 0.10;
        case "vip": return amount * 0.20;
        default: return 0;
    }
}
```

**Refactoring Strategy:**
- Use polymorphism (abstract classes/interfaces)
- Apply Strategy pattern or Template Method pattern
- Use plugin/registry patterns for extensibility

---

### 1.3 Liskov Substitution Principle (LSP) Violations

**Description:** Subtypes cannot be used in place of their base types without breaking correctness.

**Detection Heuristics:**
- Subclass methods that raise NotImplementedError for inherited methods
- Subclass that overrides a method with incompatible return types or stricter preconditions
- isinstance() checks used after polymorphic dispatch
- Empty method overrides that do nothing

**Common Patterns (Python):**
```python
# VIOLATION: Square violates Rectangle's contract
class Rectangle:
    def set_width(self, w): self.width = w
    def set_height(self, h): self.height = h

class Square(Rectangle):
    def set_width(self, w):
        self.width = w
        self.height = w  # Unexpected side effect
    def set_height(self, h):
        self.width = h
        self.height = h
```

**Refactoring Strategy:**
- Redesign the inheritance hierarchy
- Use composition over inheritance
- Ensure subclasses honor the base class contract (preconditions, postconditions, invariants)

---

### 1.4 Interface Segregation Principle (ISP) Violations

**Description:** Clients are forced to depend on interfaces they don't use.

**Detection Heuristics:**
- Interfaces/abstract classes with more than 7-10 methods
- Classes that implement an interface but leave many methods as pass/no-op/raise NotImplementedError
- "Fat" interfaces that serve multiple different client types

**Common Patterns (Java):**
```java
// VIOLATION: Fat interface
public interface Worker {
    void work();
    void eat();
    void sleep();
    void attendMeeting();
    void writeReport();
}

// Robot worker forced to implement eat() and sleep()
public class RobotWorker implements Worker {
    public void work() { /* OK */ }
    public void eat() { throw new UnsupportedOperationException(); }
    public void sleep() { throw new UnsupportedOperationException(); }
    public void attendMeeting() { /* OK */ }
    public void writeReport() { /* OK */ }
}
```

**Refactoring Strategy:**
- Split large interfaces into smaller, focused ones
- Use role-based interfaces (Workable, Feedable, Sleepable)
- Apply the Interface Segregation pattern

---

### 1.5 Dependency Inversion Principle (DIP) Violations

**Description:** High-level modules depend on low-level module implementations rather than abstractions.

**Detection Heuristics:**
- Direct instantiation of dependencies within classes (new/constructor calls to concrete classes)
- Import of concrete implementations in high-level modules
- No dependency injection or abstract factory usage
- Hardcoded database drivers, HTTP clients, or file system calls in business logic

**Common Patterns (Python):**
```python
# VIOLATION: High-level module depends on low-level implementation
class OrderService:
    def __init__(self):
        self.db = MySQLDatabase()  # Hardcoded dependency
        self.mailer = SMTPMailer()  # Hardcoded dependency

    def place_order(self, order):
        self.db.save(order)
        self.mailer.send(order.customer.email, "Order placed")
```

**Refactoring Strategy:**
- Depend on abstractions (interfaces/protocols)
- Use dependency injection (constructor, setter, or framework-based)
- Apply the Repository pattern for data access

---

## 2. DRY (Don't Repeat Yourself) Violations

**Description:** The same logic, knowledge, or code appears in multiple places.

**Detection Heuristics:**
- Identical or near-identical code blocks (3+ lines) appearing in multiple locations
- Copy-paste patterns with minor variable name changes
- Same validation logic duplicated across functions
- Configuration values hardcoded in multiple places
- Same error handling pattern repeated verbatim

**Common Code Duplication Patterns:**
```python
# VIOLATION: Duplicated validation logic
def create_user(name, email):
    if not name or len(name) < 2:
        raise ValueError("Invalid name")
    if not email or "@" not in email:
        raise ValueError("Invalid email")
    # ... create user

def update_user(user_id, name, email):
    if not name or len(name) < 2:
        raise ValueError("Invalid name")
    if not email or "@" not in email:
        raise ValueError("Invalid email")
    # ... update user
```

**Refactoring Strategy:**
- Extract common logic into shared functions/methods
- Use decorators for cross-cutting concerns
- Create validation classes or utility modules
- Apply the Template Method pattern for similar workflows

---

## 3. Common Anti-Patterns

### 3.1 God Object / God Class

**Description:** A single class that knows too much or does too much, centralizing most of the application's logic.

**Detection Heuristics:**
- Class exceeds 500 lines
- Class has more than 20 methods
- Class has more than 15 instance variables
- Class is imported by more than 10 other modules
- Class name is generic: "Manager", "Controller", "Handler", "Processor", "Helper", "Util"

**Risk Level:** HIGH

**Refactoring Strategy:**
- Identify distinct responsibilities within the class
- Extract each responsibility into a focused class
- Use the Facade pattern if a unified entry point is needed

---

### 3.2 Spaghetti Code

**Description:** Code with tangled control flow, excessive goto-like jumps, deeply nested conditionals, and poor structure.

**Detection Heuristics:**
- Functions with cyclomatic complexity > 15
- Nesting depth > 4 levels
- Multiple break/continue statements in nested loops
- Functions longer than 100 lines
- Heavy use of global variables to pass state

**Risk Level:** HIGH

**Refactoring Strategy:**
- Extract nested blocks into well-named functions
- Replace complex conditionals with guard clauses
- Use the State or Strategy pattern for complex control flow
- Apply early return pattern

---

### 3.3 Golden Hammer

**Description:** Using a familiar technology or pattern for every problem, regardless of fit.

**Detection Heuristics:**
- Same design pattern applied everywhere (e.g., Singleton for everything)
- Using inheritance where composition would be simpler
- Using ORM for simple queries and raw SQL for complex ones inconsistently
- Forcing all data into a relational database when document stores fit better

**Risk Level:** MEDIUM

**Refactoring Strategy:**
- Evaluate each problem independently
- Choose appropriate patterns and technologies per context
- Conduct design reviews with diverse perspectives

---

### 3.4 Lava Flow

**Description:** Dead code, unused variables, and legacy remnants that nobody dares to remove.

**Detection Heuristics:**
- Unreachable code after return/break/continue
- Functions/methods that are never called (no references)
- Commented-out code blocks (more than 3 consecutive lines)
- Variables assigned but never read
- Import statements for unused modules
- TODO/FIXME/HACK comments older than 6 months

**Common Patterns (Python):**
```python
# LAVA FLOW: Dead code
def process_data(data):
    result = transform(data)
    return result
    # This code is unreachable
    cleanup(data)  # Dead code

# LAVA FLOW: Commented-out code
def calculate_total(items):
    # old_total = sum(i.price for i in items)
    # if old_total > 100:
    #     old_total = old_total * 0.9
    total = sum(i.price * i.quantity for i in items)
    return total
```

**Risk Level:** LOW to MEDIUM

**Refactoring Strategy:**
- Remove dead code (version control preserves history)
- Delete commented-out code blocks
- Remove unused imports and variables
- Use code coverage tools to identify untested/unused code

---

### 3.5 Boat Anchor

**Description:** Code or components kept "just in case" they might be needed in the future.

**Detection Heuristics:**
- Classes or functions with no callers
- Abstract interfaces with only one implementation and no planned extensions
- Configuration options that are never used
- Over-engineered solutions for simple requirements

**Risk Level:** LOW

**Refactoring Strategy:**
- Apply YAGNI (You Aren't Gonna Need It)
- Remove unused abstractions
- Simplify over-engineered solutions
- Trust version control for recovery

---

### 3.6 Premature Optimization

**Description:** Optimizing code before profiling proves there is a performance problem.

**Detection Heuristics:**
- Complex caching logic without evidence of performance issues
- Bit manipulation where simple arithmetic works
- Custom data structures where built-in ones suffice
- Obfuscated code with performance comments but no benchmarks

**Risk Level:** MEDIUM

**Refactoring Strategy:**
- Profile before optimizing
- Favor readability over micro-optimizations
- Document performance-critical sections with benchmark data

---

## 4. Design Pattern Misuse

### 4.1 Singleton Overuse

**Description:** Using Singleton pattern where simple module-level state or dependency injection would suffice.

**Detection Heuristics:**
- Multiple Singleton classes in the same project
- Singletons used for configuration, logging, and database connections all at once
- Singletons that make unit testing difficult (hidden global state)
- Thread safety issues in Singleton implementation

**Common Patterns (Python):**
```python
# OVERUSE: Singleton for simple config
class Config:
    _instance = None
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

# BETTER: Module-level instance
_config = None
def get_config():
    global _config
    if _config is None:
        _config = Config()
    return _config
```

**Refactoring Strategy:**
- Use module-level state in Python
- Use dependency injection
- Reserve Singleton for truly global, shared resources

---

### 4.2 Factory Without Abstraction

**Description:** Factory pattern used without actual polymorphism, just wrapping constructors.

**Detection Heuristics:**
- Factory methods that always return the same concrete type
- Factory classes with only one create method and one product
- No interface or abstract class for the produced objects

**Risk Level:** LOW

**Refactoring Strategy:**
- Remove unnecessary factory wrapper
- Use factory only when there are multiple product variants
- Consider using simple constructor or classmethod instead

---

## 5. Naming and Documentation Issues

### 5.1 Poor Naming Conventions

**Detection Heuristics:**
- Single-letter variable names outside of loop indices (i, j, k) or lambdas
- Abbreviated names that are not industry standard (e.g., `usr_mgr` instead of `user_manager`)
- Inconsistent casing (mixing snake_case and camelCase in Python, or camelCase and snake_case in Java)
- Generic names: data, temp, result, info, item, obj, val, stuff, thing
- Boolean variables not starting with is/has/can/should
- Class names that are verbs instead of nouns
- Function names that don't describe the action

**Common Patterns:**
```python
# BAD NAMING
def proc(d, f):  # What do d and f represent?
    r = []
    for x in d:
        if f(x):
            r.append(x)
    return r

# GOOD NAMING
def filter_items(items, predicate):
    matching_items = []
    for item in items:
        if predicate(item):
            matching_items.append(item)
    return matching_items
```

**Risk Level:** MEDIUM (impacts maintainability)

---

### 5.2 Documentation Issues

**Detection Heuristics:**
- Public functions/methods without docstrings
- Outdated comments that contradict the code
- Commented-out code (more than 3 lines)
- TODO/FIXME/HACK/XXX markers (technical debt indicators)
- Missing type hints on public API functions
- README.md missing or empty

**Risk Level:** LOW to MEDIUM

**Refactoring Strategy:**
- Add docstrings to all public functions and classes
- Remove commented-out code
- Update or remove outdated comments
- Address or track TODO items
- Add type hints for public APIs

---

## 6. Complexity Indicators

### 6.1 Cyclomatic Complexity

**Description:** Measures the number of linearly independent paths through a function.

**Thresholds:**
| Complexity | Risk Level | Action |
|-----------|-----------|--------|
| 1-5 | Low | Simple, well-structured |
| 6-10 | Medium | Consider refactoring |
| 11-20 | High | Should refactor |
| 21+ | Critical | Must refactor |

**Detection:** Count decision points (if, elif, else, for, while, except, and, or, ternary).

---

### 6.2 Cognitive Complexity

**Description:** Measures how difficult code is to understand, penalizing nesting more heavily than branching.

**Thresholds:**
| Complexity | Risk Level |
|-----------|-----------|
| 0-7 | Low |
| 8-15 | Medium |
| 16-25 | High |
| 25+ | Critical |

**Detection:** Count control flow statements, with extra weight for each nesting level.

---

### 6.3 Nesting Depth

**Description:** Maximum depth of nested control structures.

**Thresholds:**
- Acceptable: ≤ 3 levels
- Warning: 4 levels
- Critical: ≥ 5 levels

**Detection:** Track indentation levels or brace nesting depth.

---

### 6.4 Function/Method Length

**Thresholds:**
- Acceptable: ≤ 30 lines
- Warning: 31-50 lines
- Should refactor: 51-100 lines
- Must refactor: > 100 lines

---

### 6.5 Parameter Count

**Thresholds:**
- Acceptable: ≤ 3 parameters
- Warning: 4-5 parameters
- Should refactor: 6-7 parameters
- Must refactor: > 7 parameters

**Refactoring:** Use parameter objects, builder pattern, or configuration objects.

---

## 7. Summary of Detection Rules

| Issue | Severity | Key Detection Heuristic |
|-------|----------|------------------------|
| SRP Violation | HIGH | Class > 300 LOC or > 10 public methods |
| OCP Violation | MEDIUM | Long type-checking if/elif/switch chains |
| LSP Violation | HIGH | Subclass raises NotImplementedError for inherited methods |
| ISP Violation | MEDIUM | Interface with > 7 methods, partial implementations |
| DIP Violation | MEDIUM | Direct instantiation of dependencies in constructors |
| DRY Violation | MEDIUM | 3+ identical lines in multiple locations |
| God Object | HIGH | Class > 500 LOC, > 20 methods, > 15 fields |
| Spaghetti Code | HIGH | Cyclomatic complexity > 15, nesting > 4 |
| Dead Code | LOW | Unreachable statements, unused functions |
| Poor Naming | MEDIUM | Single-letter vars, generic names, inconsistent casing |
| Missing Docs | LOW | Public functions without docstrings |
| High Complexity | HIGH | Cyclomatic > 10, cognitive > 15, nesting > 4 |
