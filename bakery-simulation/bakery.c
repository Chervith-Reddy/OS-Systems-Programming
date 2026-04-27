#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>

#define MAX_CUSTOMERS_INPUT 1000
#define MAX_INSIDE 25
#define NUM_CHEFS 4
#define SOFA_CAPACITY 4

// Virtual time tick microseconds (fast, but not instant to avoid busy-spin)
#define TICK_USEC 500

typedef enum {
	CS_WAITING_FOR_ARRIVAL = 0,
	CS_OUTSIDE_REJECTED,
	CS_ENTERING,
	CS_STANDING,
	CS_SITTING,
	CS_SEATED,
	CS_REQUESTED,
	CS_BAKING,
	CS_BAKED,
	CS_PAYING,
	CS_PAYMENT_READY, // finished 1 sec pay; queued for chef accept
	CS_ACCEPTING,     // chef is accepting payment
	CS_DONE
} CustomerState;

typedef struct Customer {
	long long id;
	int arrival_time;

	// Timestamps we schedule against virtual time
	int next_ready_time; // customer can start next 1s action at or after this time

	// Bookkeeping
	int is_inside;
	int has_seat;
	int seat_time; // when sat (used for bake FIFO)
	int requested_time;
	int pay_called_time;   // when "pays" printed
	int baked_ready_time;  // when baking completed (chef side)
	int leave_time;        // when acceptance completes (set by chef)

	// Concurrency states
	CustomerState state;

	// Flags set by chef
	int baking_assigned;     // set when a chef picks this customer to bake
	int baking_done;         // set at baking completion time
	int payment_accepted;    // set when chef finishes accepting (at busy_until_time)

	// Queue membership flags to prevent duplicates
	int in_standing_q;
	int in_pay_q;

	// Links for queues
	struct Customer *next;
} Customer;

// Global input list
typedef struct {
	Customer *arr[MAX_CUSTOMERS_INPUT];
	int count;
} CustomerList;

// Global queues (FIFO) using singly linked lists
typedef struct {
	Customer *head;
	Customer *tail;
	int size;
} Queue;

static void queue_init(Queue *q) {
	q->head = q->tail = NULL;
	q->size = 0;
}
static void queue_push(Queue *q, Customer *c) {
	c->next = NULL;
	if (!q->tail) {
		q->head = q->tail = c;
	} else {
		q->tail->next = c;
		q->tail = c;
	}
	q->size++;
}
static Customer* queue_pop(Queue *q) {
	if (!q->head) return NULL;
	Customer *c = q->head;
	q->head = c->next;
	if (!q->head) q->tail = NULL;
	c->next = NULL;
	q->size--;
	return c;
}
static void queue_remove_node(Queue *q, Customer *target) {
	if (!q->head || !target) return;
	Customer *prev = NULL, *cur = q->head;
	while (cur) {
		if (cur == target) break;
		prev = cur;
		cur = cur->next;
	}
	if (!cur) return;
	if (prev) prev->next = cur->next; else q->head = cur->next;
	if (q->tail == cur) q->tail = prev;
	cur->next = NULL;
	q->size--;
}

// Global simulation state
static volatile int current_time = 0;
static int start_time = -1;
static volatile int running = 1;

// Completion tracking
static int done_count = 0;
static pthread_cond_t done_cv = PTHREAD_COND_INITIALIZER;

// Bakery resources
static int inside_count = 0;
static int sofa_seats_used = 0;

// Standing queue (waiting for seat), FIFO by standing arrival
static Queue standing_q;

// Baking selection: seated customers that requested and not yet assigned; choose oldest seat_time
#define MAX_SEATED MAX_INSIDE
static CustomerList seated_list;

// Payment queue: customers that completed "pays" (1s) and await chef acceptance
static Queue pay_ready_q;

// Cash register (single)
static int cash_register_busy = 0;

// Chefs state
typedef enum { CHEF_IDLE=0, CHEF_BAKING, CHEF_ACCEPTING } ChefState;
typedef struct {
	int id; // 1..4
	ChefState state;
	int busy_until_time; // time when chef becomes free
	Customer *current_customer;
} Chef;

static Chef chefs[NUM_CHEFS];

// Mutexes and condition vars
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t tick_cv = PTHREAD_COND_INITIALIZER;       // broadcast each tick
static pthread_cond_t work_cv = PTHREAD_COND_INITIALIZER;       // signal when new work arrives or resources free

// Printing helper (thread-safe print under lock to keep order by time)
static void print_line(int ts, const char *who, long long id, const char *action) {
	printf("%d %s %lld %s\n", ts, who, id, action);
	fflush(stdout);
}

// Helper: add to seated list (unique) with bounds guard
static void seated_list_add(Customer *c) {
	for (int i = 0; i < seated_list.count; i++) {
		if (seated_list.arr[i] == c) return;
	}
	if (seated_list.count < MAX_SEATED) {
		seated_list.arr[seated_list.count++] = c;
	}
}

// Helper: remove from seated list
static void seated_list_remove(Customer *c) {
	int j = 0;
	for (int i = 0; i < seated_list.count; i++) {
		if (seated_list.arr[i] != c) {
			seated_list.arr[j++] = seated_list.arr[i];
		}
	}
	seated_list.count = j;
}

// Find next baking candidate: seated, requested, not baking assigned; oldest seat_time
static Customer* find_bake_candidate(void) {
	Customer *best = NULL;
	for (int i = 0; i < seated_list.count; i++) {
		Customer *c = seated_list.arr[i];
		if (c->state >= CS_REQUESTED && !c->baking_assigned && c->has_seat) {
			if (!best || c->seat_time < best->seat_time) best = c;
		}
	}
	return best;
}

// Timekeeper thread: increments current_time until done
static void *timekeeper_thread(void *arg) {
	(void)arg;
	while (running) {
		usleep(TICK_USEC);
		pthread_mutex_lock(&mtx);
		current_time++;
		pthread_cond_broadcast(&tick_cv);
		pthread_cond_broadcast(&work_cv);
		pthread_mutex_unlock(&mtx);
	}
	return NULL;
}

// Customer thread
static void *customer_thread(void *arg) {
	Customer *self = (Customer*)arg;

	pthread_mutex_lock(&mtx);
	// Wait until arrival time
	while (current_time < self->arrival_time) {
		pthread_cond_wait(&tick_cv, &mtx);
	}
	// Try to enter if capacity allows
	if (inside_count >= MAX_INSIDE) {
		self->state = CS_OUTSIDE_REJECTED;
		done_count++;
		pthread_cond_signal(&done_cv);
		pthread_mutex_unlock(&mtx);
		return NULL;
	}
	self->is_inside = 1;
	self->state = CS_ENTERING;
	print_line(current_time, "Customer", self->id, "enters");
	self->next_ready_time = current_time + 1;
	inside_count++;
	pthread_cond_broadcast(&work_cv);

	// Sit flow (reserve seat only when seat free)
	while (!self->has_seat) {
		while (current_time < self->next_ready_time) {
			pthread_cond_wait(&tick_cv, &mtx);
		}
		// Attempt to sit only if sofa has a seat
		if (sofa_seats_used < SOFA_CAPACITY) {
			sofa_seats_used++;
			self->has_seat = 1;
			self->state = CS_SITTING;
			print_line(current_time, "Customer", self->id, "sits");
			self->seat_time = current_time; // used for FIFO
			self->next_ready_time = current_time + 1;
			self->in_standing_q = 0; // if ever enqueued earlier
			seated_list_add(self);
			pthread_cond_broadcast(&work_cv);
		} else {
			// No seat; stand and wait for a seat to free
			if (self->state < CS_STANDING) self->state = CS_STANDING;
			if (!self->in_standing_q) {
				queue_push(&standing_q, self);
				self->in_standing_q = 1;
			}
			pthread_cond_wait(&work_cv, &mtx);
		}
	}

	// Request cake
	while (current_time < self->next_ready_time) {
		pthread_cond_wait(&tick_cv, &mtx);
	}
	self->state = CS_REQUESTED;
	self->requested_time = current_time;
	print_line(current_time, "Customer", self->id, "requests cake");
	self->next_ready_time = current_time + 1;
	pthread_cond_broadcast(&work_cv);

	// Wait until baking done
	while (!self->baking_done) {
		pthread_cond_wait(&work_cv, &mtx);
	}

	// After baking done, customer pays (1s)
	while (current_time < self->next_ready_time || current_time < self->baked_ready_time) {
		pthread_cond_wait(&tick_cv, &mtx);
	}
	self->state = CS_PAYING;
	print_line(current_time, "Customer", self->id, "pays");
	self->pay_called_time = current_time;
	self->next_ready_time = current_time + 1;

	// After 1s, add to pay_ready queue
	while (current_time < self->next_ready_time) {
		pthread_cond_wait(&tick_cv, &mtx);
	}
	if (self->state < CS_PAYMENT_READY) self->state = CS_PAYMENT_READY;
	if (!self->in_pay_q) {
		queue_push(&pay_ready_q, self);
		self->in_pay_q = 1;
	}
	pthread_cond_broadcast(&work_cv);

	// Wait for chef acceptance completion (set at chef busy_until_time)
	while (!self->payment_accepted) {
		pthread_cond_wait(&work_cv, &mtx);
	}
	// Ensure we leave exactly at the completion timestamp the chef set
	while (current_time < self->leave_time) {
		pthread_cond_wait(&tick_cv, &mtx);
	}
	print_line(current_time, "Customer", self->id, "leaves");

	// Free seat & capacity (customer's own lifecycle)
	if (self->has_seat) {
		sofa_seats_used--;
		self->has_seat = 0;
		seated_list_remove(self);
	}
	if (self->is_inside) {
		inside_count--;
		self->is_inside = 0;
	}
	// Notify chefs there may be seats available
	pthread_cond_broadcast(&work_cv);

	self->state = CS_DONE;
	done_count++;
	pthread_cond_signal(&done_cv);
	pthread_mutex_unlock(&mtx);
	return NULL;
}

// Chef thread
static void *chef_thread(void *arg) {
	Chef *me = (Chef*)arg;

	pthread_mutex_lock(&mtx);
	while (running) {
		// If busy, wait until busy_until_time
		while (me->state != CHEF_IDLE) {
			if (current_time >= me->busy_until_time) {
				// Finish the work
				if (me->state == CHEF_BAKING && me->current_customer) {
					Customer *c = me->current_customer;
					c->baking_done = 1;
					c->baked_ready_time = current_time;
					pthread_cond_broadcast(&work_cv);
				} else if (me->state == CHEF_ACCEPTING && me->current_customer) {
					Customer *c = me->current_customer;
					// Acceptance completes now; set flags and completion time for customer to leave
					c->payment_accepted = 1;
					c->leave_time = current_time;
					// Free cash register
					cash_register_busy = 0;
					pthread_cond_broadcast(&work_cv);
				}
				me->state = CHEF_IDLE;
				me->current_customer = NULL;
				continue;
			}
			pthread_cond_wait(&tick_cv, &mtx);
		}

		// Chef is idle: first, atomically seat standing customers if seats are free
		while (sofa_seats_used < SOFA_CAPACITY && standing_q.size > 0) {
			Customer *s = standing_q.head;
			if (s->state >= CS_STANDING && s->is_inside && !s->has_seat) {
				queue_pop(&standing_q);
				s->in_standing_q = 0;
				sofa_seats_used++;
				s->has_seat = 1;
				s->state = CS_SITTING;
				print_line(current_time, "Customer", s->id, "sits");
				s->seat_time = current_time;
				s->next_ready_time = current_time + 1;
				seated_list_add(s);
			} else {
				queue_pop(&standing_q);
				if (s) s->in_standing_q = 0;
			}
		}

		// 1) Prioritize accepting payment if any ready and cash register free
		Customer *pay_target = NULL;
		if (!cash_register_busy && pay_ready_q.size > 0) {
			for (Customer *p = pay_ready_q.head; p; p = p->next) {
				if (p->state >= CS_PAYMENT_READY && p->next_ready_time <= current_time) {
					pay_target = p;
					break;
				}
			}
			if (pay_target) {
				queue_remove_node(&pay_ready_q, pay_target);
				pay_target->in_pay_q = 0;
				cash_register_busy = 1;
				me->state = CHEF_ACCEPTING;
				me->current_customer = pay_target;
				pay_target->state = CS_ACCEPTING;
				printf("%d Chef %d accepts payment for Customer %lld\n", current_time, me->id, pay_target->id);
				fflush(stdout);
				me->busy_until_time = current_time + 2;
				pthread_cond_broadcast(&tick_cv);
				continue;
			}
		}

		// 2) Else consider baking if someone is waiting
		Customer *bake_target = find_bake_candidate();
		if (bake_target) {
			me->state = CHEF_BAKING;
			me->current_customer = bake_target;
			bake_target->baking_assigned = 1;
			printf("%d Chef %d bakes for Customer %lld\n", current_time, me->id, bake_target->id);
			fflush(stdout);
			me->busy_until_time = current_time + 2;
			pthread_cond_broadcast(&work_cv);
			continue;
		}

		// Nothing to do, wait
		pthread_cond_wait(&work_cv, &mtx);
	}
	pthread_mutex_unlock(&mtx);
	return NULL;
}

// Parsing helpers
static int parse_line(char *line, int *ts, long long *cid) {
	size_t len = strlen(line);
	while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r')) line[--len] = '\0';
	if (strcmp(line, "<EOF>") == 0) return 0;
	int t;
	char word[32];
	long long id;
	int n = sscanf(line, "%d %31s %lld", &t, word, &id);
	if (n == 3 && strcmp(word, "Customer") == 0) {
		*ts = t;
		*cid = id;
		return 1;
	}
	return -1; // invalid
}

int main(void) {
	// Read input
	char *line = NULL;
	size_t cap = 0;
	Customer *customers[MAX_CUSTOMERS_INPUT];
	int n_customers = 0;

	while (1) {
		ssize_t r = getline(&line, &cap, stdin);
		if (r < 0) break;
		if (strcmp(line, "<EOF>\n") == 0 || strcmp(line, "<EOF>\r\n") == 0 || strcmp(line, "<EOF>") == 0) {
			break;
		}
		int ts;
		long long cid;
		int ok = parse_line(line, &ts, &cid);
		if (ok == 0) break;
		if (ok < 0) continue; // ignore malformed lines
		if (n_customers >= MAX_CUSTOMERS_INPUT) continue;
		Customer *c = (Customer*)calloc(1, sizeof(Customer));
		if (c == NULL) {
			perror("Failed to allocate memory for customer");
			for (int k = 0; k < n_customers; k++) free(customers[k]);
			free(line);
			return 1;
		}
		c->id = cid;
		c->arrival_time = ts;
		c->state = CS_WAITING_FOR_ARRIVAL;
		customers[n_customers++] = c;
	}
	free(line);

	// Sort by arrival time stable (optional but keeps deterministic order of thread creation)
	for (int i = 0; i < n_customers; i++) {
		for (int j = i+1; j < n_customers; j++) {
			if (customers[j]->arrival_time < customers[i]->arrival_time) {
				Customer *tmp = customers[i];
				customers[i] = customers[j];
				customers[j] = tmp;
			}
		}
	}

	if (n_customers == 0) {
		return 0;
	}

	// Initialize globals
	queue_init(&standing_q);
	queue_init(&pay_ready_q);
	seated_list.count = 0;

	start_time = customers[0]->arrival_time;
	current_time = start_time;

	// Start timekeeper
	pthread_t t_timekeeper;
	int rc = pthread_create(&t_timekeeper, NULL, timekeeper_thread, NULL);
	if (rc != 0) {
		fprintf(stderr, "pthread_create(timekeeper) failed: %d\n", rc);
		return 1;
	}

	// Start chef threads
	for (int i = 0; i < NUM_CHEFS; i++) {
		chefs[i].id = i+1;
		chefs[i].state = CHEF_IDLE;
		chefs[i].busy_until_time = 0;
		chefs[i].current_customer = NULL;
	}

	pthread_t chef_threads[NUM_CHEFS];
	for (int i = 0; i < NUM_CHEFS; i++) {
		rc = pthread_create(&chef_threads[i], NULL, chef_thread, &chefs[i]);
		if (rc != 0) {
			fprintf(stderr, "pthread_create(chef %d) failed: %d\n", i+1, rc);
			return 1;
		}
	}

	// Start customer threads
	pthread_t *cust_threads = (pthread_t*)malloc(sizeof(pthread_t) * n_customers);
	if (cust_threads == NULL) {
		perror("Failed to allocate memory for customer threads");
		for (int i = 0; i < n_customers; i++) free(customers[i]);
		return 1;
	}
	for (int i = 0; i < n_customers; i++) {
		rc = pthread_create(&cust_threads[i], NULL, customer_thread, customers[i]);
		if (rc != 0) {
			fprintf(stderr, "pthread_create(customer %d) failed: %d\n", i, rc);
			return 1;
		}
	}

	// Wait until all customers are done or rejected, without polling
	pthread_mutex_lock(&mtx);
	while (done_count < n_customers) {
		pthread_cond_wait(&done_cv, &mtx);
	}
	pthread_mutex_unlock(&mtx);

	// Stop running
	pthread_mutex_lock(&mtx);
	running = 0;
	pthread_cond_broadcast(&tick_cv);
	pthread_cond_broadcast(&work_cv);
	pthread_mutex_unlock(&mtx);

	// Join all
	for (int i = 0; i < n_customers; i++) {
		pthread_join(cust_threads[i], NULL);
	}
	for (int i = 0; i < NUM_CHEFS; i++) {
		pthread_join(chef_threads[i], NULL);
	}
	pthread_join(t_timekeeper, NULL);

	// Cleanup
	for (int i = 0; i < n_customers; i++) free(customers[i]);
	free(cust_threads);

	return 0;
}
